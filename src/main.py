"""NetFusion monitor with an on-demand local per-connection proxy."""
import atexit
import json
import os
import re
import subprocess
import sys
import time
import psutil
from pathlib import Path

# Frozen watchdog children must never enter Qt, the GUI singleton, or startup registration.
if __name__ == "__main__" and "--proxy-guardian" in sys.argv[1:]:
    from proxy_guardian import guardian_main
    raise SystemExit(guardian_main())

from PySide6.QtCore import QLockFile, QSettings, QStandardPaths, QThread, QTimer, Qt, Signal
from PySide6.QtGui import QAction, QFont, QIcon
from PySide6.QtWidgets import (
    QApplication, QCheckBox, QFrame, QHBoxLayout, QLabel, QMainWindow,
    QMessageBox, QPushButton, QSystemTrayIcon, QMenu, QVBoxLayout, QWidget,
    QScrollArea, QComboBox, QPlainTextEdit,
)
from proxy_engine import AdapterPath, HTTP_PROXY_PORT, HTTP_PROXY_HOST, SOCKS_PROXY_PORT, LocalProxyEngine
from proxy_settings import SystemProxyLease, recover_pending_system_proxy
from proxy_guardian import start_proxy_guardian, proxy_recovery_settings
from routing_rules import BypassRules, ProcessResolver
from tun_manager import TunManager, runtime_status, is_admin

APP_NAME = "NetFusion"
RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"


def app_version():
    bundle_root = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent.parent))
    try:
        return (bundle_root / "VERSION").read_text(encoding="utf-8").strip()
    except OSError:
        return "development"


APP_VERSION = app_version()


def app_icon():
    """Load the provided icon from source or the PyInstaller bundle."""
    bundle_root = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent.parent))
    return QIcon(str(bundle_root / "icon" / "icon.png"))


class SnapshotThread(QThread):
    snapshot_ready = Signal(object, object)

    def run(self):
        self.snapshot_ready.emit(*get_network_snapshot())


from network_monitor import get_network_snapshot, paths_from_adapters, HealthMonitor


def connection_kind(adapter):
    """A display label, never an eligibility filter for virtual interfaces."""
    label = " ".join(str(adapter.get(k, "")) for k in ("Name", "InterfaceDescription")).lower()
    if any(word in label for word in ("wi-fi", "wifi", "wireless", "802.11", "wlan")):
        return "Wi-Fi"
    if any(word in label for word in ("bluetooth", "personal area network")):
        return "Bluetooth"
    if any(word in label for word in ("rndis", "remote ndi", "usb tether", "usb ethernet")):
        return "Ethernet"
    if adapter.get("HardwareInterface") is False or any(word in label for word in (
        "warp", "cloudflare", "vpn", "wireguard", "virtual", "netfusion-tun", "vethernet",
    )):
        return "Virtual"
    if any(word in label for word in ("ethernet", "gigabit", "gbe")):
        return "Ethernet"
    return "Other"


def set_login_start(enabled):
    """Set a per-user sign-in entry; this does not require administrator access."""
    if sys.platform != "win32":
        return False
    try:
        import winreg
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY, 0, winreg.KEY_SET_VALUE) as key:
            if enabled:
                if getattr(sys, "frozen", False):
                    command = f'"{sys.executable}" --tray'
                else:
                    startup_python = os.path.join(os.path.dirname(sys.executable), "pythonw.exe")
                    if not os.path.isfile(startup_python):
                        startup_python = sys.executable
                    command = f'"{startup_python}" "{os.path.abspath(__file__)}" --tray'
                winreg.SetValueEx(key, APP_NAME, 0, winreg.REG_SZ, command)
            else:
                try:
                    winreg.DeleteValue(key, APP_NAME)
                except FileNotFoundError:
                    pass
        return True
    except (OSError, ImportError):
        return False


class StatCard(QFrame):
    def __init__(self, eyebrow, value, detail):
        super().__init__(); self.setObjectName("card")
        layout = QVBoxLayout(self); layout.setContentsMargins(18, 16, 18, 16)
        title = QLabel(eyebrow.upper()); title.setObjectName("eyebrow")
        self.value = QLabel(value); self.value.setObjectName("metric")
        detail_label = QLabel(detail); detail_label.setObjectName("muted")
        layout.addWidget(title); layout.addWidget(self.value); layout.addWidget(detail_label)


class AdapterCard(QFrame):
    def __init__(self, name, subtitle, status, speed):
        super().__init__(); self.setObjectName("adapterCard")
        layout = QVBoxLayout(self); layout.setContentsMargins(16, 10, 16, 10)
        heading = QHBoxLayout()
        name_label = QLabel(name); name_label.setObjectName("adapterName")
        name_label.setTextFormat(Qt.TextFormat.PlainText)
        heading.addWidget(name_label); heading.addStretch()
        self.status_label = QLabel(status); self.status_label.setObjectName("status")
        heading.addWidget(self.status_label); layout.addLayout(heading)
        self.detail_label = QLabel(subtitle + (" · " + speed if speed else ""))
        self.detail_label.setTextFormat(Qt.TextFormat.PlainText)
        self.detail_label.setWordWrap(True); self.detail_label.setObjectName("muted")
        self.health_label = QLabel("Health: not yet probed"); self.health_label.setObjectName("smallMuted")
        self.health_label.setWordWrap(True)
        self.throughput_label = QLabel("Adapter traffic: waiting for counter samples")
        self.throughput_label.setObjectName("smallMuted")
        self.throughput_label.setWordWrap(True)
        for label in (self.detail_label, self.health_label, self.throughput_label):
            layout.addWidget(label)


class MainWindow(QMainWindow):
    def __init__(self, start_hidden=False, settings=None, *, smoke_test=False):
        super().__init__()
        self.settings = settings if settings is not None else QSettings("NetFusion", "NetFusion")
        self.proxy_lease = SystemProxyLease(self.settings)
        self.proxy_guardian = None
        self.proxy_engine = None
        self.tun_manager = None
        self.system_proxy_managed = False
        self.boost_active = False
        self._eligible = False
        self._boost_paths = []
        self._discovered_paths = []
        self._adapter_cards = {}
        self._adapter_rows = []
        self.health_monitor = HealthMonitor(interval=5, failure_threshold=3, recovery_threshold=2)
        self._active_path_signature = ()
        self._last_counters = {}
        self._last_proxy_bytes = None
        self._proxy_sample_engine = None
        self._last_proxy_sample = None
        self._last_sample = time.monotonic()
        self._tray_exit = False
        self._snapshot_thread = None
        self._refresh_pending = False
        self._closing = False
        self._recovery_attention = False
        self._runtime_diagnostic = "Passive smoke render: discovery and health probes are deferred; no routing or sign-in settings are activated." if smoke_test else ""
        self._online_kinds = set()
        self._ready_kinds = set()
        self._warp_active = False
        self.routing_mode = self.settings.value("routingMode", "system_proxy")
        if self.routing_mode not in ("system_proxy", "tun"):
            self.routing_mode = "system_proxy"
        self.algorithm = self.settings.value("algorithm", "weighted_round_robin")
        if self.algorithm not in ("weighted_round_robin", "least_loaded"):
            self.algorithm = "weighted_round_robin"
        self.host_affinity = self.settings.value("hostAffinity", False, type=bool)
        self._rules_error = ""
        try:
            subnets = self.settings.value("bypassSubnets", "\n".join(BypassRules().subnets))
            processes = self.settings.value("bypassProcesses", "")
            self.bypass_rules = BypassRules(self._rule_lines(subnets), self._rule_lines(processes))
        except (TypeError, ValueError) as exc:
            self.bypass_rules = BypassRules()
            self._rules_error = f"Stored bypass policy is invalid; correct it and Apply before starting: {exc}"
        self.setWindowIcon(app_icon())
        self.setWindowTitle("NetFusion"); self.resize(1080, 900); self.setMinimumSize(800, 600)
        self.build_ui(); self.setup_tray(); self.update_mode_ui()
        if not smoke_test:
            self.refresh()
        self.timer = QTimer(self); self.timer.timeout.connect(self.refresh); self.timer.setInterval(3000)
        self.health_timer = QTimer(self); self.health_timer.timeout.connect(self.update_health); self.health_timer.setInterval(1000)
        self.telemetry_timer = QTimer(self); self.telemetry_timer.timeout.connect(self.sample_telemetry); self.telemetry_timer.setInterval(1000)
        if not smoke_test:
            self.timer.start(); self.health_timer.start(); self.telemetry_timer.start()
            self.health_monitor.start()
        if start_hidden and QSystemTrayIcon.isSystemTrayAvailable():
            self.hide()

    def build_ui(self):
        root = QWidget(); root.setObjectName("root"); self.setCentralWidget(root)
        outer = QVBoxLayout(root); outer.setContentsMargins(26, 20, 26, 18); outer.setSpacing(14)

        header = QHBoxLayout()
        titlebox = QVBoxLayout(); titlebox.setSpacing(3)
        title = QLabel("NetFusion"); title.setObjectName("pageTitle")
        desc = QLabel(f"Version {APP_VERSION} · Your connections stay untouched until Boost."); desc.setObjectName("muted")
        titlebox.addWidget(title); titlebox.addWidget(desc); header.addLayout(titlebox); header.addStretch()
        self.engine_badge = QLabel("PASSIVE"); self.engine_badge.setObjectName("statusBadge")
        header.addWidget(self.engine_badge, alignment=Qt.AlignmentFlag.AlignVCenter); outer.addLayout(header)

        scroll = QScrollArea(); scroll.setObjectName("contentScroll"); scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        content = QWidget(); content.setObjectName("dashboardContent"); cv = QVBoxLayout(content); cv.setContentsMargins(0, 2, 8, 6); cv.setSpacing(12)
        scroll.setWidget(content); outer.addWidget(scroll, 1)

        hero = QFrame(); hero.setObjectName("hero"); hv = QVBoxLayout(hero)
        hv.setContentsMargins(18, 16, 18, 16); hv.setSpacing(8)
        heading = QLabel("Connections"); heading.setObjectName("sectionTitle"); hv.addWidget(heading)
        self.connection_summary = QLabel("Checking your connections…"); self.connection_summary.setObjectName("heroTitle")
        hv.addWidget(self.connection_summary)
        self.engine_text = QLabel(); self.engine_text.setObjectName("muted"); self.engine_text.setWordWrap(True)
        hv.addWidget(self.engine_text)
        self.diagnostics_label = QLabel(); self.diagnostics_label.setObjectName("smallMuted")
        self.diagnostics_label.setWordWrap(True); hv.addWidget(self.diagnostics_label)
        controls = QHBoxLayout()
        self.mode_combo = QComboBox()
        self.mode_combo.addItem("System Proxy", "system_proxy"); self.mode_combo.addItem("TUN", "tun")
        self.mode_combo.setCurrentIndex(self.mode_combo.findData(self.routing_mode))
        self.mode_combo.currentIndexChanged.connect(lambda _index: self.set_routing_mode(self.mode_combo.currentData()))
        self.algorithm_combo = QComboBox()
        self.algorithm_combo.addItem("Weighted round-robin", "weighted_round_robin")
        self.algorithm_combo.addItem("Least loaded", "least_loaded")
        self.algorithm_combo.setCurrentIndex(self.algorithm_combo.findData(self.algorithm))
        self.algorithm_combo.currentIndexChanged.connect(self.set_algorithm_preference)
        self.affinity_checkbox = QCheckBox("Host affinity")
        self.affinity_checkbox.setChecked(self.host_affinity)
        self.affinity_checkbox.setToolTip("Optional: pin a destination host to one uplink for session compatibility.")
        self.affinity_checkbox.toggled.connect(self.set_affinity_preference)
        controls.addWidget(QLabel("Routing")); controls.addWidget(self.mode_combo)
        controls.addWidget(QLabel("Algorithm")); controls.addWidget(self.algorithm_combo)
        controls.addWidget(self.affinity_checkbox); controls.addStretch(); hv.addLayout(controls)
        actions = QHBoxLayout(); actions.setSpacing(8)
        self.start_btn = QPushButton("Boost Connections"); self.start_btn.setObjectName("primary")
        self.start_btn.clicked.connect(self.start_boost)
        self.stop_btn = QPushButton("Stop Routing"); self.stop_btn.clicked.connect(self.stop_boost)
        self.stop_btn.setEnabled(False)
        refresh_btn = QPushButton("Refresh"); refresh_btn.clicked.connect(self.refresh)
        actions.addWidget(self.start_btn); actions.addWidget(self.stop_btn); actions.addStretch(); actions.addWidget(refresh_btn)
        hv.addLayout(actions)
        self.boost_hint = QLabel(); self.boost_hint.setObjectName("smallMuted"); self.boost_hint.setWordWrap(True)
        hv.addWidget(self.boost_hint); cv.addWidget(hero)

        metrics = QHBoxLayout(); metrics.setSpacing(10)
        self.adapters_card = StatCard("Healthy / usable uplinks", "0", "One can route · two or more can aggregate streams")
        self.download_card = StatCard("Adapter sum download", "—", "psutil adapter counters · MB/s")
        self.upload_card = StatCard("Adapter sum upload", "—", "psutil adapter counters · MB/s")
        for card in (self.adapters_card, self.download_card, self.upload_card):
            metrics.addWidget(card)
        cv.addLayout(metrics)
        forwarded_metrics = QHBoxLayout()
        self.forwarded_download_card = StatCard("Forwarded download", "—", "Aggregation proxy payload · MB/s")
        self.forwarded_upload_card = StatCard("Forwarded upload", "—", "TUN direct bypass is not included")
        forwarded_metrics.addWidget(self.forwarded_download_card)
        forwarded_metrics.addWidget(self.forwarded_upload_card)
        cv.addLayout(forwarded_metrics)
        self.adapter_totals = QLabel("Adapter sum: waiting for counter samples. Virtual adapters may overlap physical traffic.")
        self.adapter_totals.setWordWrap(True); self.adapter_totals.setObjectName("smallMuted"); cv.addWidget(self.adapter_totals)
        self.proxy_totals = QLabel("Proxy forwarded: stopped · payload counters are separate from adapter totals.")
        self.proxy_totals.setWordWrap(True); self.proxy_totals.setObjectName("muted"); cv.addWidget(self.proxy_totals)

        section = QHBoxLayout(); section.setContentsMargins(2, 4, 2, 0)
        section_title = QLabel("Available connections"); section_title.setObjectName("sectionTitle")
        section.addWidget(section_title); section.addStretch()
        self.adapters_hint = QLabel("Discovery 3–5s · health and traffic 1s"); self.adapters_hint.setObjectName("smallMuted")
        section.addWidget(self.adapters_hint); cv.addLayout(section)
        self.adapter_layout = QVBoxLayout(); self.adapter_layout.setSpacing(6); cv.addLayout(self.adapter_layout)
        self.health_note = QLabel("Gateway ICMP ping reports round-trip latency and no-reply loss; firewall filtering and local errors can also cause missing replies. Source/interface-bound TCP probes determine routing eligibility independently for IPv4 and IPv6. Unknown means not yet sampled.")
        self.health_note.setWordWrap(True); self.health_note.setObjectName("smallMuted"); cv.addWidget(self.health_note)

        rules_card = QFrame(); rules_card.setObjectName("subtleCard")
        rules_layout = QVBoxLayout(rules_card)
        rules_title = QLabel("Bypass policy · Stop to edit"); rules_title.setObjectName("sectionTitle")
        rules_layout.addWidget(rules_title)
        editors = QHBoxLayout()
        subnet_column = QVBoxLayout(); process_column = QVBoxLayout()
        subnet_column.addWidget(QLabel("Subnets · strict IPv4 / IPv6 CIDR, one per line"))
        process_column.addWidget(QLabel("Processes · exact executable filenames, one per line"))
        self.subnet_editor = QPlainTextEdit(); self.subnet_editor.setMaximumHeight(110)
        self.process_editor = QPlainTextEdit(); self.process_editor.setMaximumHeight(110)
        self.subnet_editor.setPlainText(str(self.settings.value("bypassSubnets", "\n".join(self.bypass_rules.subnets))))
        self.process_editor.setPlainText(str(self.settings.value("bypassProcesses", "\n".join(self.bypass_rules.processes))))
        self.process_editor.setPlaceholderText("game.exe\nbrowser.exe")
        subnet_column.addWidget(self.subnet_editor); process_column.addWidget(self.process_editor)
        editors.addLayout(subnet_column); editors.addLayout(process_column); rules_layout.addLayout(editors)
        self.apply_rules_btn = QPushButton("Apply bypass policy")
        self.apply_rules_btn.clicked.connect(self.apply_bypass_rules); rules_layout.addWidget(self.apply_rules_btn)
        self.rules_status = QLabel(self._rules_error or "Default private, loopback, link-local and IPv6 ULA subnets bypass aggregation.")
        self.rules_status.setWordWrap(True); self.rules_status.setObjectName("smallMuted")
        rules_layout.addWidget(self.rules_status)
        ownership = QLabel("System Proxy process matching is best effort: unknown TCP ownership cannot guarantee per-process bypass. TUN bypass is direct on the primary interface after capture; not an OS capture exemption.")
        ownership.setWordWrap(True); ownership.setObjectName("smallMuted"); rules_layout.addWidget(ownership)
        cv.addWidget(rules_card)
        settings_card = QFrame(); settings_card.setObjectName("subtleCard")
        settings_layout = QVBoxLayout(settings_card); settings_layout.setContentsMargins(14, 10, 14, 10)
        self.login_checkbox = QCheckBox("Launch at Windows sign-in and stay in the tray")
        self.login_checkbox.setChecked(bool(
            self.settings.value("launchAtLogin", False, type=bool)
        ))
        self.login_checkbox.toggled.connect(self.set_login_preference); settings_layout.addWidget(self.login_checkbox)
        self.warp_label = QLabel("Cloudflare WARP is not configured by NetFusion while passive.")
        self.warp_label.setObjectName("smallMuted"); self.warp_label.setWordWrap(True)
        settings_layout.addWidget(self.warp_label); cv.addWidget(settings_card)
        note = QLabel(
            "Aggregation is per TCP connection or UDP destination flow, not packet bonding. Concurrent streams and independent internet uplinks are needed for aggregate bandwidth gains. Enable host affinity only when destination session compatibility needs it."
        )
        note.setObjectName("smallMuted"); note.setWordWrap(True); cv.addWidget(note)

    def setup_tray(self):
        self.tray = QSystemTrayIcon(self); self.tray.setToolTip("NetFusion — passive network monitor")
        self.tray.setIcon(app_icon())
        menu = QMenu()
        show = QAction("Open NetFusion", self); show.triggered.connect(self.show_window); menu.addAction(show)
        self.tray_boost_action = QAction("Start Routing", self)
        self.tray_boost_action.triggered.connect(self.start_boost); menu.addAction(self.tray_boost_action)
        self.tray_stop_action = QAction("Stop Routing", self)
        self.tray_stop_action.triggered.connect(self.stop_boost); self.tray_stop_action.setEnabled(False)
        menu.addAction(self.tray_stop_action)
        refresh = QAction("Refresh adapters", self); refresh.triggered.connect(self.refresh); menu.addAction(refresh)
        mode_menu = menu.addMenu("Routing mode (Stop to change)")
        self.tray_mode_actions = {}
        for mode, title in (("system_proxy", "System Proxy"), ("tun", "TUN")):
            action = QAction(title, self); action.setCheckable(True)
            action.setChecked(mode == self.routing_mode)
            action.triggered.connect(lambda _checked=False, chosen=mode: self.set_routing_mode(chosen))
            mode_menu.addAction(action); self.tray_mode_actions[mode] = action
        menu.addSeparator()
        quit_action = QAction("Exit NetFusion", self); quit_action.triggered.connect(self.exit_app); menu.addAction(quit_action)
        self.tray.setContextMenu(menu); self.tray.activated.connect(self.tray_activated)
        if QSystemTrayIcon.isSystemTrayAvailable(): self.tray.show()

    def show_window(self):
        self.showNormal(); self.raise_(); self.activateWindow()
        self.timer.setInterval(3000)
        self.refresh()

    def tray_activated(self, reason):
        if reason == QSystemTrayIcon.ActivationReason.DoubleClick: self.show_window()

    @staticmethod
    def _rule_lines(text):
        if not isinstance(text, str):
            raise ValueError("Bypass entries must be text, one per line.")
        return [line for line in text.splitlines() if line.strip()]

    def apply_bypass_rules(self):
        if self.boost_active:
            self.rules_status.setText("Stop routing before applying bypass changes.")
            return False
        try:
            rules = BypassRules(self._rule_lines(self.subnet_editor.toPlainText()),
                                self._rule_lines(self.process_editor.toPlainText()))
        except (TypeError, ValueError) as exc:
            self.rules_status.setText(f"Invalid bypass policy: {exc}")
            return False
        self.bypass_rules = rules; self._rules_error = ""
        self.settings.setValue("bypassSubnets", "\n".join(rules.subnets))
        self.settings.setValue("bypassProcesses", "\n".join(rules.processes))
        self.rules_status.setText("Bypass policy applied. Matching flows use the primary path; local destinations retain local routing.")
        return True

    def set_routing_mode(self, mode):
        if self.boost_active or mode not in ("system_proxy", "tun"):
            self.mode_combo.blockSignals(True)
            self.mode_combo.setCurrentIndex(self.mode_combo.findData(self.routing_mode))
            self.mode_combo.blockSignals(False)
            return False
        self.routing_mode = mode
        self.mode_combo.blockSignals(True)
        self.mode_combo.setCurrentIndex(self.mode_combo.findData(mode))
        self.mode_combo.blockSignals(False)
        self.settings.setValue("routingMode", mode)
        self.update_mode_ui()
        return True

    def set_algorithm_preference(self, _index):
        if self.boost_active:
            self.algorithm_combo.blockSignals(True)
            self.algorithm_combo.setCurrentIndex(self.algorithm_combo.findData(self.algorithm))
            self.algorithm_combo.blockSignals(False)
            return
        self.algorithm = self.algorithm_combo.currentData()
        self.settings.setValue("algorithm", self.algorithm)

    def set_affinity_preference(self, enabled):
        if self.boost_active:
            self.affinity_checkbox.blockSignals(True)
            self.affinity_checkbox.setChecked(self.host_affinity)
            self.affinity_checkbox.blockSignals(False)
            return
        self.host_affinity = enabled
        self.settings.setValue("hostAffinity", enabled)

    def set_login_preference(self, enabled):
        if not set_login_start(enabled):
            QMessageBox.warning(self, "Startup setting", "Could not update the Windows sign-in startup entry.")
            self.login_checkbox.blockSignals(True); self.login_checkbox.setChecked(not enabled)
            self.login_checkbox.blockSignals(False); return
        self.settings.setValue("launchAtLogin", enabled)

    def _prepare_proxy_guardian(self):
        if self.proxy_guardian is None:
            self.proxy_guardian = start_proxy_guardian(self.settings)
            self.proxy_lease = SystemProxyLease(self.proxy_guardian.settings)
        self.proxy_guardian.ensure_running()

    def _cancel_proxy_guardian(self):
        if self.proxy_guardian is None:
            return True, ""
        try:
            cancelled, message = self.proxy_guardian.cancel()
        except Exception as exc:
            return False, f"Proxy guardian cancellation failed: {exc}"
        if cancelled:
            self.proxy_guardian = None
            if message and message not in self._runtime_diagnostic:
                self._runtime_diagnostic = " ".join(filter(None, (self._runtime_diagnostic, message)))
        return cancelled, message

    def start_boost(self):
        self.refresh()
        if self.boost_active:
            return
        if not self._eligible:
            QMessageBox.information(self, "No usable internet path", "Connect at least one active adapter with a usable IPv4 or IPv6 source and default gateway. One path can route, but cannot aggregate bandwidth.")
            return
        if not self.apply_bypass_rules():
            return
        if self.routing_mode == "tun":
            ready, runtime_message = runtime_status()
            if not is_admin() or not ready:
                message = ("TUN requires an administrator. Stop and run NetFusion as administrator manually; NetFusion will not elevate itself."
                           if not is_admin() else runtime_message)
                QMessageBox.information(self, "TUN is not ready", message)
                return
        primary = min(self._boost_paths, key=lambda path: (path.is_virtual, path.metric, path.interface_index))
        engine = LocalProxyEngine(self._boost_paths, bypass_rules=self.bypass_rules,
                                  primary_path=primary, strategy=self.algorithm,
                                  host_affinity=self.host_affinity, process_resolver=ProcessResolver())
        proxy_started = False
        try:
            engine.start()
            proxy_started = True
            if self.routing_mode == "tun":
                self.tun_manager = TunManager(primary, socks_address=(HTTP_PROXY_HOST, SOCKS_PROXY_PORT),
                                              bypass_subnets=self.bypass_rules.subnets,
                                              bypass_processes=self.bypass_rules.processes)
                if self.tun_manager.start() is False or not self.tun_manager.running:
                    raise RuntimeError(self.tun_manager.diagnostics)
                takeover = "tun"
            else:
                self._prepare_proxy_guardian()
                takeover = self.proxy_lease.acquire()
                if takeover != "managed":
                    cancelled, message = self._cancel_proxy_guardian()
                    if not cancelled:
                        raise RuntimeError(message)
        except Exception as exc:
            if self.routing_mode == "tun":
                if self.tun_manager is not None:
                    try:
                        if self.tun_manager.stop() is False:
                            raise RuntimeError(self.tun_manager.diagnostics)
                    except Exception as cleanup_error:
                        self.proxy_engine = engine
                        self.boost_active = True
                        self._recovery_attention = True
                        self._runtime_diagnostic = f"TUN startup failed ({exc}); cleanup failed ({cleanup_error}). Listeners remain open; retry Stop."
                        self._active_path_signature = self._path_signature(self._boost_paths)
                        self.update_mode_ui()
                        QMessageBox.warning(self, "TUN cleanup needs attention", self._runtime_diagnostic)
                        return
                    self.tun_manager = None
                engine.stop()
                QMessageBox.warning(self, "Could not start TUN", f"TUN startup failed; Windows proxy settings were not changed.\n\n{exc}")
                return
            recovery_settings = self.proxy_guardian.settings if self.proxy_guardian is not None else self.settings
            recovery_ok, recovery_message = recover_pending_system_proxy(recovery_settings)
            recovery_failed = bool(recovery_message and not recovery_ok)
            if proxy_started and recovery_failed:
                # Keep the proxy alive if rollback failed; otherwise apps may
                # still point at localhost after its listener has disappeared.
                self.proxy_engine = engine
                self.system_proxy_managed = True
                self.boost_active = True
                self._active_path_signature = self._path_signature(self._boost_paths)
                self.update_mode_ui()
            else:
                engine.stop()
                self._cancel_proxy_guardian()
            recovery_detail = (
                "\n\nProxy recovery status: " + recovery_message
                if recovery_message else ""
            )
            QMessageBox.warning(
                self, "Could not start Boost",
                f"NetFusion could not start its local proxy or prepare the Windows proxy setting.\n\n{exc}"
                f"{recovery_detail}",
            )
            return
        self.proxy_engine = engine
        self._active_path_signature = self._path_signature(self._boost_paths)
        self.system_proxy_managed = takeover == "managed"
        self.boost_active = True
        self.update_mode_ui()
        message = (
            "TUN routing is active; Windows proxy settings were not taken over."
            if self.routing_mode == "tun" else
            f"Boost is active. New proxy connections are assigned across available links."
            if self.system_proxy_managed else
            f"Local proxy is active at {HTTP_PROXY_HOST}:{HTTP_PROXY_PORT}; existing Windows proxy settings "
            "were preserved. Configure an app to use this HTTP proxy or SOCKS5 at "
            f"{HTTP_PROXY_HOST}:{SOCKS_PROXY_PORT}."
        )
        self.tray.showMessage("NetFusion", message, QSystemTrayIcon.MessageIcon.Information, 5000)

    def stop_boost(self, reason=None):
        if not self.boost_active:
            return self._cancel_proxy_guardian()[0]
        was_managed = self.system_proxy_managed
        if was_managed:
            restored, restore_message = self.proxy_lease.release()
            if not restored:
                self._recovery_attention = True
                self._runtime_diagnostic = f"Proxy recovery needs attention: {restore_message}. Listeners remain open; retry Stop after resolving the error."
                self.engine_badge.setText("●  RECOVERY NEEDS ATTENTION")
                self.engine_text.setText(
                    "NetFusion could not restore the Windows proxy setting. The local proxy is still running "
                    "so traffic is not sent to a closed local port. Resolve the registry error, then try Stop again."
                )
                self.tray.showMessage(
                    "NetFusion could not stop safely", restore_message,
                    QSystemTrayIcon.MessageIcon.Critical, 10000,
                )
                return False
            self.system_proxy_managed = False  # A cancellation retry must not release an already-restored lease.
        else:
            restored, restore_message = True, ""
        cancelled, guardian_message = self._cancel_proxy_guardian()
        if not cancelled:
            self._recovery_attention = True
            self._runtime_diagnostic = guardian_message
            self.update_mode_ui()
            return False
        if self.tun_manager is not None:
            try:
                if self.tun_manager.stop() is False:
                    raise RuntimeError(self.tun_manager.diagnostics)
            except Exception as exc:
                self._recovery_attention = True
                self._runtime_diagnostic = f"TUN cleanup needs attention: {exc}. Listeners remain open; retry Stop."
                self.update_mode_ui()
                return False
            self.tun_manager = None
        engine = self.proxy_engine
        self.proxy_engine = None
        if engine is not None:
            engine.stop()
        self.system_proxy_managed = False
        self.boost_active = False
        if self._recovery_attention and not guardian_message:
            self._runtime_diagnostic = ""
        self._recovery_attention = False
        self._active_path_signature = ()
        self.update_mode_ui()
        if self.timer:
            self.timer.setInterval(5000 if self.isHidden() else 3000)
        if restore_message and not restored:
            message = restore_message
        else:
            default_message = (
                "TUN capture stopped and sidecar cleanup completed. Local listeners stopped; Windows proxy settings were not taken over."
                if self.routing_mode == "tun" else
                "Boost stopped. NetFusion restored the previous proxy settings; routes and DNS were not changed."
                if was_managed else
                "Boost stopped. Windows proxy settings were left unchanged; routes and DNS were not changed."
            )
            message = reason or default_message
            if restore_message and "changed by another app" in restore_message:
                message = restore_message
        self.tray.showMessage("NetFusion", message, QSystemTrayIcon.MessageIcon.Information, 5000)
        return True

    def update_mode_ui(self):
        for control in (self.mode_combo, self.algorithm_combo, self.affinity_checkbox,
                        self.subnet_editor, self.process_editor, self.apply_rules_btn):
            control.setEnabled(not self.boost_active)
        for mode, action in self.tray_mode_actions.items():
            action.setEnabled(not self.boost_active)
            action.setChecked(mode == self.routing_mode)
        self.diagnostics_label.setText(self._runtime_diagnostic or (
            "TUN captures system traffic into SOCKS5. Requires a verified sing-box/Wintun runtime and manual Run as administrator. Bypass is direct on the primary interface after capture."
            if self.routing_mode == "tun" else
            "System Proxy affects proxy-aware applications only. Existing proxy/PAC settings are preserved; unknown TCP process ownership cannot guarantee executable bypass."
        ))
        count = len(self._boost_paths)
        mode_label = "TUN" if self.routing_mode == "tun" else "System Proxy"
        algorithm_label = "weighted round-robin" if self.algorithm == "weighted_round_robin" else "least loaded"
        if self.boost_active:
            self.engine_badge.setText(f"●  {mode_label.upper()} ACTIVE")
            mode_detail = ("System traffic is captured through TUN into SOCKS5. Windows proxy settings are not taken over."
                           if self.routing_mode == "tun" else
                           "Windows HTTP/HTTPS proxy is managed by NetFusion." if self.system_proxy_managed else
                           "Existing Windows proxy/PAC settings were preserved; configure proxy-aware apps manually.")
            self.engine_text.setText(f"{mode_detail} New flows use {algorithm_label} across {count} healthy / usable paths. Host affinity is {'on' if self.host_affinity else 'off'}. HTTP {HTTP_PROXY_HOST}:{HTTP_PROXY_PORT} · SOCKS5 {HTTP_PROXY_HOST}:{SOCKS_PROXY_PORT}.")
        else:
            self.engine_badge.setText("●  PASSIVE MONITORING")
            self.engine_text.setText("Passive monitoring reads adapter status/counters and runs bound ICMP/TCP health probes. No routing listener, TUN capture, Windows proxy, route, DNS or sign-in entry is activated by opening the dashboard.")
        self.connection_summary.setText(f"{count} healthy / usable internet path(s)" if count else "Waiting for a healthy / usable internet path")
        self.start_btn.setText("Routing Active" if self.boost_active else "Start Routing")
        self.boost_hint.setText(
            "One usable path: no aggregation; routing can still run."
            if count == 1 else
            f"{count} paths: concurrent streams may aggregate across independent uplinks; one TCP/UDP flow is not bonded."
            if count else
            "Waiting for a usable IPv4 or IPv6 internet path. Listeners remain active for recovery; established healthy flows are unchanged."
            if self.boost_active else "Waiting for at least one usable IPv4 or IPv6 internet path."
        )
        self.start_btn.setEnabled(not self.boost_active)
        self.stop_btn.setEnabled(self.boost_active)
        self.tray_boost_action.setEnabled(not self.boost_active)
        self.tray_stop_action.setEnabled(self.boost_active)
        self.tray.setToolTip(f"NetFusion · {mode_label} active" if self.boost_active else "NetFusion · passive monitoring")
        if self._recovery_attention:
            self.engine_badge.setText("●  RECOVERY NEEDS ATTENTION")
        if hasattr(self, "timer"):
            self.timer.setInterval(5000 if self.isHidden() else 3000)

    def refresh(self):
        if self._closing:
            return
        if self._snapshot_thread is not None and self._snapshot_thread.isRunning():
            self._refresh_pending = True
            return
        self._refresh_pending = False
        thread = SnapshotThread(self)
        self._snapshot_thread = thread
        thread.snapshot_ready.connect(self.apply_snapshot)
        thread.finished.connect(self.snapshot_finished)
        thread.start()

    def snapshot_finished(self):
        thread = self._snapshot_thread
        self._snapshot_thread = None
        if thread is not None:
            thread.deleteLater()
        if self._refresh_pending and not self._closing:
            self.refresh()

    def apply_snapshot(self, adapters, counter_rows):
        if self._closing:
            return
        candidates = [dict(row, _kind=connection_kind(row)) for row in adapters if isinstance(row, dict)]
        self._adapter_rows = candidates
        self._online_kinds = {a["_kind"] for a in candidates if a.get("Status") == "Up"}
        discovered = paths_from_adapters(candidates)
        if self._path_signature(discovered) != self._path_signature(self._discovered_paths):
            self._discovered_paths = discovered
            self.health_monitor.update_paths(discovered)
        self._boost_paths = self.health_monitor.healthy_paths()
        self._ready_kinds = {connection_kind(a) for a in candidates
                             if a.get("ifIndex") in {p.interface_index for p in self._boost_paths}}
        self._eligible = bool(self._boost_paths)
        self.adapters_card.value.setText(str(len(self._boost_paths)))
        self.connection_summary.setText(
            f"{len(self._boost_paths)} usable internet path(s)" if self._boost_paths else "Waiting for a usable internet path"
        )
        self._warp_active = any(a.get("Status") == "Up" and any(word in
            (str(a.get("Name", "")) + " " + str(a.get("InterfaceDescription", ""))).lower()
            for word in ("warp", "cloudflare")) for a in candidates)
        self.warp_label.setText(
            "WARP / virtual uplink coexistence is untested. Route-usable virtual adapters remain eligible; NetFusion does not configure WARP."
            if self._warp_active else "Physical and virtual adapters are visible. Only NetFusion's own TUN is excluded from egress."
        )
        self.render_adapter_cards()
        self.update_health()

    def render_adapter_cards(self):
        while self.adapter_layout.count():
            item = self.adapter_layout.takeAt(0)
            if item.widget() is not None:
                item.widget().deleteLater()
        self._adapter_cards = {}
        paths = {path.interface_index: path for path in self._discovered_paths}
        for adapter in self._adapter_rows:
            index = adapter.get("ifIndex")
            path = paths.get(index)
            v4 = path.ipv4_address if path else adapter.get("IPv4Address", "")
            gw4 = path.gateway if path else adapter.get("IPv4Gateway", "")
            v6 = path.ipv6_address if path else adapter.get("IPv6Address", "")
            gw6 = path.ipv6_gateway if path else adapter.get("IPv6Gateway", "")
            speed = path.link_speed_mbps if path else adapter.get("LinkSpeedMbps", 0)
            speed_text = f"{speed:g} Mbps" if isinstance(speed, (int, float)) and speed else str(adapter.get("LinkSpeed", "unknown"))
            own_tun = str(adapter.get("Name", "")).casefold().startswith("netfusion")
            detail = (f"{adapter.get('InterfaceDescription', '')} · ifIndex {index} · {speed_text}\n"
                      f"IPv4 {v4 or '—'} / gateway {gw4 or '—'} · IPv6 {v6 or '—'} / gateway {gw6 or '—'}")
            status = "Own TUN · not an uplink" if own_tun else str(adapter.get("Status", "Unknown"))
            card = AdapterCard(adapter["_kind"] + " · " + str(adapter.get("Name", "Adapter")), detail, status, "")
            self._adapter_cards[index] = card
            self.adapter_layout.addWidget(card)
        if not self._adapter_rows:
            self.adapter_layout.addWidget(QLabel("No network adapters found."))

    def sample_telemetry(self):
        if self._closing:
            return
        now = time.monotonic()
        elapsed = max(now - self._last_sample, 0.01)
        telemetry = self.proxy_engine.telemetry_snapshot() if self.proxy_engine is not None else {}
        proxy_adapters = telemetry.get("adapters", {})
        self.update_forwarded_rates(telemetry, now)
        try:
            counts = psutil.net_io_counters(pernic=True)
        except (OSError, RuntimeError, psutil.Error) as exc:
            self.download_card.value.setText("Unavailable"); self.upload_card.value.setText("Unavailable")
            self.adapter_totals.setText(f"Adapter counters unavailable: {exc}")
            return
        current = {}; rx_delta = tx_delta = rx_total = tx_total = 0
        for row in self._adapter_rows:
            name = row.get("Name", ""); index = row.get("ifIndex")
            card = self._adapter_cards.get(index)
            count = counts.get(name)
            if count is None:
                if card is not None:
                    card.throughput_label.setText("Adapter counters unavailable for this Windows interface name.")
                continue
            rx, tx = count.bytes_recv, count.bytes_sent
            current[name] = (rx, tx)
            rx_total += rx; tx_total += tx
            old = self._last_counters.get(name)
            drx = max(0, rx - old[0]) if old else 0
            dtx = max(0, tx - old[1]) if old else 0
            rx_delta += drx; tx_delta += dtx
            rate = f"↓ {drx / elapsed / 1_000_000:.2f} MB/s · ↑ {dtx / elapsed / 1_000_000:.2f} MB/s" if old else "sampling rate…"
            forwarded = proxy_adapters.get(index, {})
            proxy_detail = (f" · proxy ↓ {forwarded.get('rx_bytes', 0) / 1_000_000:.2f} MB / ↑ {forwarded.get('tx_bytes', 0) / 1_000_000:.2f} MB"
                            f" · active {forwarded.get('active_connections', 0)} · errors {forwarded.get('errors', 0)}")
            if card is not None:
                card.throughput_label.setText(f"Adapter {rate} · totals ↓ {rx / 1_000_000:.2f} MB / ↑ {tx / 1_000_000:.2f} MB{proxy_detail}")
        if not current:
            self.download_card.value.setText("Unavailable"); self.upload_card.value.setText("Unavailable")
        elif self._last_counters:
            self.download_card.value.setText(f"{rx_delta / elapsed / 1_000_000:.2f} MB/s")
            self.upload_card.value.setText(f"{tx_delta / elapsed / 1_000_000:.2f} MB/s")
        else:
            self.download_card.value.setText("—"); self.upload_card.value.setText("—")
        self.adapter_totals.setText(f"Adapter sum ({len(current)}/{len(self._adapter_rows)} mapped) totals ↓ {rx_total / 1_000_000:.2f} MB / ↑ {tx_total / 1_000_000:.2f} MB · since OS counter reset, not proxy payload. Virtual adapter traffic may overlap physical traffic.")
        self.proxy_totals.setText(
            f"Proxy forwarded ↓ {telemetry.get('rx_bytes', 0) / 1_000_000:.2f} MB / ↑ {telemetry.get('tx_bytes', 0) / 1_000_000:.2f} MB · {telemetry.get('active_connections', 0)} active connections · current routing session payload only; TUN bypass is not included."
            if telemetry else "Proxy forwarded: stopped · payload counters are separate from adapter totals."
        )
        self._last_counters = current; self._last_sample = now

    def update_forwarded_rates(self, telemetry, now):
        elapsed = max(now - self._last_proxy_sample, 0.01) if self._last_proxy_sample is not None else 0.01
        self._last_proxy_sample = now
        self.proxy_totals.setText(
            f"Proxy forwarded ↓ {telemetry.get('rx_bytes', 0) / 1_000_000:.2f} MB / ↑ {telemetry.get('tx_bytes', 0) / 1_000_000:.2f} MB · {telemetry.get('active_connections', 0)} active connections · current routing session payload only; TUN bypass is not included."
            if self.proxy_engine is not None else "Proxy forwarded: stopped · payload counters are separate from adapter totals."
        )
        if self.proxy_engine is None:
            self.forwarded_download_card.value.setText("Stopped")
            self.forwarded_upload_card.value.setText("Stopped")
            self._last_proxy_bytes = None
            self._proxy_sample_engine = None
            return
        current = (telemetry.get("rx_bytes", 0), telemetry.get("tx_bytes", 0))
        if self._proxy_sample_engine is self.proxy_engine and self._last_proxy_bytes is not None:
            rx = max(0, current[0] - self._last_proxy_bytes[0]) / elapsed / 1_000_000
            tx = max(0, current[1] - self._last_proxy_bytes[1]) / elapsed / 1_000_000
            self.forwarded_download_card.value.setText(f"{rx:.2f} MB/s")
            self.forwarded_upload_card.value.setText(f"{tx:.2f} MB/s")
        else:
            self.forwarded_download_card.value.setText("—")
            self.forwarded_upload_card.value.setText("—")
        self._last_proxy_bytes = current
        self._proxy_sample_engine = self.proxy_engine

    def update_health(self):
        if self._closing:
            return
        if self.boost_active and self.system_proxy_managed and self.proxy_guardian is not None:
            try:
                self.proxy_guardian.ensure_running()
            except OSError as exc:
                self._runtime_diagnostic = f"Proxy guardian stopped: {exc}. Restoring Windows proxy settings."
                self.stop_boost(self._runtime_diagnostic)
        if self.boost_active and self.tun_manager is not None and not self.tun_manager.running:
            self._runtime_diagnostic = f"TUN exited unexpectedly: {self.tun_manager.diagnostics}"
            self.stop_boost(self._runtime_diagnostic)
        self._boost_paths = self.health_monitor.healthy_paths()
        self._eligible = bool(self._boost_paths)
        self.adapters_card.value.setText(str(len(self._boost_paths)))
        health = self.health_monitor.snapshot()
        for index, card in self._adapter_cards.items():
            row = health.get(index, {})
            latency = row.get("latency_ms"); loss = row.get("loss_percent")
            latency_text = f"{latency:.1f} ms" if latency is not None else "unknown"
            loss_text = f"{loss:.1f}%" if loss is not None else "unknown"
            gateway_latency = row.get("gateway_latency_ms")
            ping_loss = row.get("packet_loss_percent")
            ping_text = f"{gateway_latency:.1f} ms" if gateway_latency is not None else "unknown"
            ping_loss_text = f"{ping_loss:.1f}%" if ping_loss is not None else "unknown"
            families = " · ".join(f"{name.upper()} {state.get('health', 'unknown')}" for name, state in row.get("families", {}).items())
            card.health_label.setText(f"Health: {row.get('health', 'not eligible / not probed')} · Gateway ping {ping_text} · ping loss {ping_loss_text} · TCP latency {latency_text} · TCP probe failure {loss_text} · {families}")
        if self.boost_active and self.proxy_engine is not None:
            signature = self._path_signature(self._boost_paths)
            if signature != self._active_path_signature:
                self.proxy_engine.update_paths(self._boost_paths)
                self._active_path_signature = signature
        self.update_mode_ui()

    @staticmethod
    def _path_signature(paths):
        return tuple(sorted(paths, key=lambda path: path.interface_index))

    def emergency_cleanup(self):
        """Release owned routing resources without accessing Qt during process exit."""
        try:
            if self.system_proxy_managed:
                if not self.proxy_lease.release()[0]:
                    return False  # Keep the guardian armed for parent-death recovery.
                self.system_proxy_managed = False
            if not self._cancel_proxy_guardian()[0]:
                return False
            if self.tun_manager is not None:
                if self.tun_manager.stop() is False:
                    return False
                self.tun_manager = None
            if self.proxy_engine is not None:
                self.proxy_engine.stop()
                self.proxy_engine = None
            self.boost_active = False
            return True
        except Exception:
            return False

    def shutdown_monitoring(self):
        if self._closing:
            return
        self._closing = True
        self.timer.stop(); self.health_timer.stop(); self.telemetry_timer.stop()
        self.health_monitor.stop()
        thread = self._snapshot_thread
        if thread is not None and thread.isRunning():
            thread.wait()
        self.tray.hide()

    def exit_app(self):
        if not self.stop_boost(
            "NetFusion exited. Boost stopped and proxy settings were restored."
        ):
            self._tray_exit = False
            self.showNormal()
            QMessageBox.critical(
                self,
                "Cannot exit safely",
                "NetFusion kept Boost running because Windows proxy recovery failed. Fix the reported "
                "setting problem and use Stop Boost before exiting, so apps are not left pointing at a closed proxy.",
            )
            return
        self._tray_exit = True
        self.shutdown_monitoring()
        self.tray.hide(); QApplication.quit()

    def closeEvent(self, event):
        if not self._tray_exit and QSystemTrayIcon.isSystemTrayAvailable():
            event.ignore(); self.hide()
            self.tray.showMessage("NetFusion", "Routing continues in the tray. Use Stop or Exit to stop safely.",
                                  QSystemTrayIcon.MessageIcon.Information, 2500)
            return
        if not self.stop_boost():
            event.ignore(); self.showNormal()
            return
        self.shutdown_monitoring()
        event.accept()

    def hideEvent(self, event):
        self.timer.setInterval(5000)
        super().hideEvent(event)


def configure_application(app):
    app.setOrganizationName("NetFusion")
    app.setApplicationName(APP_NAME)
    app.setFont(QFont("Segoe UI", 10))
    app.setWindowIcon(app_icon())
    app.setStyleSheet("""
        QWidget#root, QWidget#dashboardContent { background:#0b1020; color:#edf2ff; }
        QLabel { color:#d4deee; }
        QComboBox, QPlainTextEdit { color:#e8eefb; background:#17243a; border:1px solid #334563; border-radius:5px; padding:4px; }
        QComboBox QAbstractItemView { color:#e8eefb; background:#17243a; selection-background-color:#334563; }
        QScrollArea#contentScroll, QScrollArea#contentScroll QWidget#qt_scrollarea_viewport { background:transparent; border:0; }
        QLabel#pageTitle { font-size:24px; font-weight:700; color:#f3f6ff; }
        QLabel#sectionTitle { font-size:15px; font-weight:650; color:#e8eefb; }
        QLabel#heroTitle { font-size:20px; font-weight:650; color:#f3f6ff; }
        QLabel#muted { color:#a6b2c8; font-size:12px; }
        QLabel#smallMuted { color:#8998b2; font-size:11px; }
        QLabel#statusBadge { color:#b9f4d8; background:#142a28; padding:7px 12px; border-radius:10px; font-size:11px; font-weight:700; }
        QFrame#hero, QFrame#card, QFrame#adapterCard, QFrame#subtleCard { background:#111a2b; border:1px solid #263550; border-radius:12px; }
        QFrame#hero { background:#121e31; }
        QFrame#adapterCard { background:#10192a; }
        QLabel#eyebrow { color:#8998b2; font-size:10px; font-weight:700; letter-spacing:1px; }
        QLabel#metric { font-size:21px; font-weight:650; color:#8ee7ff; }
        QLabel#adapterName { font-size:13px; font-weight:650; color:#e8eefb; }
        QLabel#status { color:#70e1b2; font-weight:650; font-size:11px; }
        QPushButton { color:#e8eefb; background:#1b2940; border:1px solid #334563; border-radius:8px; padding:8px 12px; font-size:12px; }
        QPushButton:hover { background:#263a59; } QPushButton:disabled { color:#748097; background:#141c2b; }
        QPushButton#primary { color:#07111e; background:#8ee7ff; border:0; font-weight:700; }
        QPushButton#primary:hover { background:#b1efff; }
        QPushButton#primary:disabled { color:#75839a; background:#202b3d; border:1px solid #303d52; }
        QCheckBox { color:#c5d0e4; spacing:8px; font-size:12px; }
        QScrollBar:vertical { background:transparent; width:8px; margin:2px; }
        QScrollBar::handle:vertical { background:#334563; border-radius:4px; min-height:24px; }
        QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical { height:0; }
    """)


def recover_startup_proxy(settings):
    messages = []
    recovered, message = recover_pending_system_proxy(settings)
    if message and not recovered:
        return False, message
    if message:
        messages.append(message)
    recovered, message = recover_pending_system_proxy(proxy_recovery_settings(settings))
    if message and not recovered:
        return False, message
    if message:
        messages.append(message)
    return True, "\n".join(messages)


def run_application(argv=None):
    """Normal guarded GUI or isolated, side-effect-free executable UI smoke."""
    import argparse
    import tempfile
    parser = argparse.ArgumentParser(description="NetFusion network routing dashboard")
    parser.add_argument("--tray", action="store_true")
    parser.add_argument("--smoke-test", action="store_true")
    parser.add_argument("--smoke-output", type=Path)
    parser.add_argument("--smoke-screenshot", type=Path)
    args = parser.parse_args(sys.argv[1:] if argv is None else argv)
    if (args.smoke_output or args.smoke_screenshot) and not args.smoke_test:
        parser.error("--smoke-output and --smoke-screenshot require --smoke-test")
    app = QApplication.instance() or QApplication([sys.argv[0]])
    configure_application(app)
    if args.smoke_test:
        scratch = Path(os.environ.get("TMPDIR") or (Path.home() / "AppData" / "Local" / "NetFusion" / "smoke"))
        scratch.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix="netfusion-smoke-", dir=scratch) as directory:
            settings = QSettings(str(Path(directory) / "smoke.ini"), QSettings.Format.IniFormat)
            instance_lock = QLockFile(str(Path(directory) / "smoke.lock"))
            if not instance_lock.tryLock(0):
                return 1
            window = MainWindow(settings=settings, smoke_test=True)
            # Always show smoke UI, including when --tray is also supplied.
            window.show()
            output = args.smoke_output or scratch / f"NetFusion-smoke-{os.getpid()}.json"
            screenshot = args.smoke_screenshot or scratch / f"NetFusion-smoke-{os.getpid()}.png"
            result_code = [1]

            def finish_smoke():
                try:
                    screenshot.parent.mkdir(parents=True, exist_ok=True)
                    image = window.grab()
                    saved = not image.isNull() and image.save(str(screenshot), "PNG")
                    passive = not window.boost_active and window.proxy_engine is None and window.tun_manager is None and not window.system_proxy_managed
                    data = {
                        "version": APP_VERSION, "passive": passive, "mode": window.routing_mode,
                        "window_visible": window.isVisible(), "proxy_running": window.proxy_engine is not None,
                        "tun_running": window.tun_manager is not None, "settings_keys": settings.allKeys(),
                        "settings_isolated": True, "discovery_enabled": False,
                        "qt_platform": app.platformName(), "screenshot": str(screenshot.resolve()),
                        "screenshot_width": image.width(), "screenshot_height": image.height(),
                        "verified": bool(saved and passive and window.isVisible() and not settings.allKeys()),
                    }
                    output.parent.mkdir(parents=True, exist_ok=True)
                    output.write_text(json.dumps(data, indent=2), encoding="utf-8")
                    result_code[0] = 0 if data["verified"] else 1
                except Exception as exc:
                    print(f"NetFusion smoke failed: {exc}", file=sys.stderr)
                finally:
                    window._tray_exit = True
                    window.close()
                    app.quit()

            QTimer.singleShot(2000, finish_smoke)
            app.exec()
            instance_lock.unlock()
            return result_code[0]
    lock_dir = Path(QStandardPaths.writableLocation(QStandardPaths.StandardLocation.AppLocalDataLocation))
    lock_dir.mkdir(parents=True, exist_ok=True)
    instance_lock = QLockFile(str(lock_dir / "NetFusion.lock"))
    instance_lock.setStaleLockTime(30000)
    if not instance_lock.tryLock(0):
        if not args.tray:
            QMessageBox.information(None, "NetFusion is already running", "Open NetFusion from the system tray.")
        return 0
    settings = QSettings("NetFusion", "NetFusion")
    recovery_ok, recovery_message = recover_startup_proxy(settings)
    if recovery_message and not recovery_ok:
        QMessageBox.critical(None, "Windows proxy recovery failed", recovery_message + "\n\nNetFusion will not start until the interrupted proxy settings can be recovered.")
        return 1
    # Sign-in registration is changed only by an explicit checkbox action.
    window = MainWindow(start_hidden=args.tray, settings=settings)
    app.aboutToQuit.connect(window.emergency_cleanup)
    atexit.register(window.emergency_cleanup)
    if recovery_message:
        QTimer.singleShot(0, lambda: window.tray.showMessage("NetFusion recovery", recovery_message, QSystemTrayIcon.MessageIcon.Warning, 7000))
    if not (args.tray and QSystemTrayIcon.isSystemTrayAvailable()):
        window.show()
    try:
        return app.exec()
    finally:
        if window.emergency_cleanup():
            atexit.unregister(window.emergency_cleanup)
        window.shutdown_monitoring()
        instance_lock.unlock()


if __name__ == "__main__":
    sys.exit(run_application())
