from __future__ import annotations

import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from PySide6.QtCore import QSettings  # noqa: E402
from PySide6.QtWidgets import QApplication, QSystemTrayIcon  # noqa: E402
from main import MainWindow, connection_kind  # noqa: E402


class FakeEngine:
    def __init__(self):
        self.stopped = False
        self.paths = []

    def update_paths(self, paths):
        self.paths = list(paths)

    def stop(self):
        self.stopped = True


class AdapterStateTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self):
        self.refresh_patch = patch.object(MainWindow, "refresh", lambda _self: None)
        self.refresh_patch.start()
        self.health_start_patch = patch("main.HealthMonitor.start")
        self.health_start_patch.start()
        self.directory = tempfile.TemporaryDirectory(dir=os.environ["TMPDIR"])
        self.settings = QSettings(str(Path(self.directory.name) / "app.ini"), QSettings.Format.IniFormat)
        from unittest.mock import Mock
        self.guardian = Mock()
        self.guardian.settings = self.settings
        self.guardian.cancel.return_value = (True, "")
        self.guardian_patch = patch("main.start_proxy_guardian", return_value=self.guardian, create=True)
        self.guardian_patch.start()
        self.window = MainWindow(settings=self.settings)

    def tearDown(self):
        self.window._tray_exit = True
        self.window.close()
        self.refresh_patch.stop()
        self.health_start_patch.stop()
        self.guardian_patch.stop()
        self.app.processEvents()
        self.directory.cleanup()

    def sample_adapters(self):
        return [
            {
                "Name": "Ethernet 2",
                "InterfaceDescription": "Remote NDIS based Internet Sharing Device",
                "Status": "Up",
                "LinkSpeed": "426 Mbps",
                "ifIndex": 16,
                "HardwareInterface": True,
                "IPv4Address": "10.99.26.9",
                "IPv4Gateway": "10.99.26.77",
            },
            {
                "Name": "Wi-Fi",
                "InterfaceDescription": "MediaTek Wi-Fi 6 MT7921 Wireless LAN Card",
                "Status": "Up",
                "LinkSpeed": "866 Mbps",
                "ifIndex": 6,
                "HardwareInterface": True,
                "IPv4Address": "192.168.1.5",
                "IPv4Gateway": "192.168.1.1",
            },
        ]

    def activate_fake_boost(self, adapters):
        self.window._boost_paths = []
        self.window.apply_snapshot(adapters, [])
        engine = FakeEngine()
        self.window.proxy_engine = engine
        self.window.boost_active = True
        self.window.system_proxy_managed = False
        self.window._active_path_signature = self.window._path_signature(self.window._boost_paths)
        return engine

    def test_remote_ndis_tether_is_detected_as_ethernet_and_warp_is_visible(self):
        adapters = self.sample_adapters()
        self.assertEqual(connection_kind(adapters[0]), "Ethernet")
        self.assertEqual(connection_kind(adapters[1]), "Wi-Fi")
        self.assertEqual(connection_kind({
            "Name": "CloudflareWARP",
            "InterfaceDescription": "Cloudflare WARP Interface",
            "Status": "Up",
            "HardwareInterface": False,
        }), "Virtual")

    def test_bluetooth_and_virtual_usb_tether_candidates_are_recognized(self):
        bluetooth = {
            "Name": "Bluetooth Network Connection",
            "InterfaceDescription": "Bluetooth Device (Personal Area Network)",
            "Status": "Up", "HardwareInterface": False,
        }
        usb = {
            "Name": "USB Tether", "InterfaceDescription": "Remote NDIS",
            "Status": "Up", "HardwareInterface": False,
        }
        self.assertEqual(connection_kind(bluetooth), "Bluetooth")
        self.assertEqual(connection_kind(usb), "Ethernet")

    def test_three_usable_uplinks_are_eligible_without_ethernet_wifi_pair(self):
        adapters = self.sample_adapters()
        adapters[0]["Name"] = "USB Tether"
        adapters[0]["HardwareInterface"] = False
        adapters.append({
            "Name": "Bluetooth PAN", "InterfaceDescription": "Bluetooth Personal Area Network",
            "Status": "Up", "LinkSpeed": "24 Mbps", "ifIndex": 22,
            "HardwareInterface": False, "IPv4Address": "172.20.10.2", "IPv4Gateway": "172.20.10.1",
        })
        self.window.apply_snapshot(adapters, [])
        self.assertTrue(self.window._eligible)
        self.assertEqual(len(self.window._boost_paths), 3)
        self.assertEqual(self.window.adapters_card.value.text(), "3")

    def test_bypass_editor_validates_persists_and_only_applies_while_stopped(self):
        self.assertTrue(hasattr(self.window, "subnet_editor"), "Editable bypass policy is missing")
        self.window.subnet_editor.setPlainText("10.0.0.0/8\nfc00::/7")
        self.window.process_editor.setPlainText("game.exe\nBrowser.EXE")
        self.assertTrue(self.window.apply_bypass_rules())
        self.assertEqual(self.window.bypass_rules.processes, ("game.exe", "Browser.EXE"))
        self.assertEqual(self.window.bypass_rules.subnets, ("10.0.0.0/8", "fc00::/7"))
        other = MainWindow(settings=self.settings)
        try:
            self.assertEqual(other.bypass_rules.processes, self.window.bypass_rules.processes)
            self.assertEqual(other.subnet_editor.toPlainText(), "10.0.0.0/8\nfc00::/7")
        finally:
            other._tray_exit = True
            other.close()
        before = self.settings.value("bypassSubnets")
        for invalid in ("10.1.2.3/8", "not-a-subnet", " 10.0.0.0/8"):
            with self.subTest(subnet=invalid):
                self.window.subnet_editor.setPlainText(invalid)
                self.assertFalse(self.window.apply_bypass_rules())
                self.assertEqual(self.settings.value("bypassSubnets"), before)
        self.window.subnet_editor.setPlainText("10.0.0.0/8")
        for invalid in ("*.exe", "C:\\games\\game.exe", "game", " game.exe"):
            with self.subTest(process=invalid):
                self.window.process_editor.setPlainText(invalid)
                self.assertFalse(self.window.apply_bypass_rules())
        self.activate_fake_boost(self.sample_adapters())
        self.window.update_mode_ui()
        self.assertFalse(self.window.subnet_editor.isEnabled())
        self.assertFalse(self.window.process_editor.isEnabled())
        self.assertFalse(self.window.apply_rules_btn.isEnabled())
        self.assertFalse(self.window.apply_bypass_rules())
        self.assertEqual(self.window.bypass_rules.processes, ("game.exe", "Browser.EXE"))

    def test_forwarded_payload_rates_are_not_inflated_by_adapter_counters(self):
        from unittest.mock import Mock
        self.assertTrue(hasattr(self.window, "forwarded_download_card"), "Real forwarded throughput rates are missing")
        self.window.apply_snapshot(self.sample_adapters(), [])
        engine = Mock()
        engine.telemetry_snapshot.side_effect = [
            {"rx_bytes": 1000, "tx_bytes": 1000, "active_connections": 1, "adapters": {}},
            {"rx_bytes": 2_001_000, "tx_bytes": 1_001_000, "active_connections": 1, "adapters": {}},
        ]
        self.window.proxy_engine = engine
        with patch("main.psutil.net_io_counters", return_value={}), patch("main.time.monotonic", side_effect=[10.0, 11.0]):
            self.window.sample_telemetry()
            self.window.sample_telemetry()
        self.assertEqual(self.window.forwarded_download_card.value.text(), "2.00 MB/s")
        self.assertEqual(self.window.forwarded_upload_card.value.text(), "1.00 MB/s")
        self.assertEqual(self.window.download_card.value.text(), "Unavailable")
        self.assertIn("TUN bypass", self.window.proxy_totals.text())

    def test_forwarded_rates_continue_when_os_counter_collection_fails(self):
        from unittest.mock import Mock
        engine = Mock()
        engine.telemetry_snapshot.side_effect = [
            {"rx_bytes": 0, "tx_bytes": 0, "active_connections": 1, "adapters": {}},
            {"rx_bytes": 2_000_000, "tx_bytes": 1_000_000, "active_connections": 1, "adapters": {}},
        ]
        self.window.proxy_engine = engine
        with patch("main.psutil.net_io_counters", side_effect=OSError("counter access failed")), patch("main.time.monotonic", side_effect=[10.0, 11.0]):
            self.window.sample_telemetry()
            self.window.sample_telemetry()
        self.assertEqual(self.window.forwarded_download_card.value.text(), "2.00 MB/s", "OS counter failure corrupted the independent forwarded sample clock")
        self.assertIn("1 active", self.window.proxy_totals.text())

    def test_gateway_ping_loss_is_separate_from_tcp_health(self):
        from unittest.mock import Mock
        self.window.apply_snapshot(self.sample_adapters(), [])
        paths = self.window._boost_paths
        monitor = Mock(); monitor.healthy_paths.return_value = paths
        monitor.snapshot.return_value = {6: {"health": "healthy", "latency_ms": 12.0,
            "loss_percent": 0.0, "gateway_latency_ms": 3.0, "packet_loss_percent": 25.0,
            "message": "ICMP filtering can cause missing replies", "families": {"ipv4": {"health": "healthy"}}}}
        self.window.health_monitor = monitor
        self.window.update_health()
        text = self.window._adapter_cards[6].health_label.text()
        self.assertIn("Gateway ping 3.0 ms", text, "Measured ICMP latency is not displayed")
        self.assertIn("ping loss 25.0%", text)
        self.assertIn("TCP latency 12.0 ms", text)
        self.assertIn("firewall", self.window.health_note.text().lower())

    def test_missing_adapter_counter_mapping_never_displays_a_stale_rate(self):
        from types import SimpleNamespace
        self.window.apply_snapshot(self.sample_adapters()[:1], [])
        samples = [{"Ethernet 2": SimpleNamespace(bytes_recv=1000, bytes_sent=1000)},
                   {"Ethernet 2": SimpleNamespace(bytes_recv=1_001_000, bytes_sent=1_001_000)}, {}]
        with patch("main.psutil.net_io_counters", side_effect=samples), \
             patch("main.time.monotonic", side_effect=[10.0, 11.0, 12.0]):
            self.window.sample_telemetry(); self.window.sample_telemetry()
            self.assertEqual(self.window.download_card.value.text(), "1.00 MB/s")
            self.window.sample_telemetry()
        self.assertEqual(self.window.download_card.value.text(), "Unavailable")
        self.assertIn("0/1", self.window.adapter_totals.text())
        self.assertIn("unavailable", self.window._adapter_cards[16].throughput_label.text().lower())

    def test_one_second_adapter_totals_are_separate_from_proxy_payload(self):
        from types import SimpleNamespace
        from unittest.mock import Mock
        self.assertTrue(hasattr(self.window, "sample_telemetry"), "One-second adapter telemetry is missing")
        self.window.apply_snapshot(self.sample_adapters(), [])
        first = {"Wi-Fi": SimpleNamespace(bytes_recv=1_000_000, bytes_sent=500_000),
                 "Ethernet 2": SimpleNamespace(bytes_recv=2_000_000, bytes_sent=1_000_000)}
        second = {"Wi-Fi": SimpleNamespace(bytes_recv=3_000_000, bytes_sent=1_500_000),
                  "Ethernet 2": SimpleNamespace(bytes_recv=5_000_000, bytes_sent=3_000_000)}
        engine = Mock(); engine.telemetry_snapshot.return_value = {
            "rx_bytes": 100_000, "tx_bytes": 50_000, "active_connections": 2,
            "adapters": {6: {"rx_bytes": 100_000, "tx_bytes": 50_000, "active_connections": 2, "errors": 1}}
        }
        self.window.proxy_engine = engine
        with patch("main.psutil.net_io_counters", side_effect=[first, second]) as counters, \
             patch("main.time.monotonic", side_effect=[10.0, 11.0]):
            self.window.sample_telemetry()
            self.window.sample_telemetry()
        self.assertEqual(counters.call_args.kwargs, {"pernic": True})
        self.assertEqual(self.window.telemetry_timer.interval(), 1000)
        self.assertEqual(self.window.download_card.value.text(), "5.00 MB/s")
        self.assertEqual(self.window.upload_card.value.text(), "3.00 MB/s")
        self.assertIn("8.00 MB", self.window.adapter_totals.text())
        self.assertIn("4.50 MB", self.window.adapter_totals.text())
        card = self.window._adapter_cards[6]
        self.assertIn("2.00 MB/s", card.throughput_label.text())
        self.assertIn("3.00 MB", card.throughput_label.text())
        self.assertIn("Proxy forwarded", self.window.proxy_totals.text())
        self.assertIn("0.10 MB", self.window.proxy_totals.text())
        self.assertIn("2", self.window.proxy_totals.text())
        self.assertIn("errors 1", card.throughput_label.text())

    def test_monitor_workers_continue_in_tray_and_shutdown_on_real_close(self):
        from unittest.mock import Mock
        monitor = Mock(); monitor.healthy_paths.return_value = []; monitor.snapshot.return_value = {}
        with patch("main.HealthMonitor", return_value=monitor):
            window = MainWindow(settings=self.settings)
        try:
            monitor.start.assert_called_once()
            self.assertGreaterEqual(window.timer.interval(), 2000)
            self.assertLessEqual(window.timer.interval(), 5000)
            self.assertEqual(window.health_timer.interval(), 1000)
            with patch.object(QSystemTrayIcon, "isSystemTrayAvailable", return_value=True):
                window.close()
            self.assertTrue(window.health_timer.isActive())
            monitor.stop.assert_not_called()
            with patch.object(QSystemTrayIcon, "isSystemTrayAvailable", return_value=False):
                window.close()
            monitor.stop.assert_called_once()
            self.assertFalse(window.timer.isActive())
            self.assertFalse(window.health_timer.isActive())
        finally:
            window._tray_exit = True
            window.close()

    def test_health_updates_new_flow_pool_and_displays_honest_dual_stack_diagnostics(self):
        from unittest.mock import Mock
        self.assertTrue(hasattr(self.window, "update_health"), "Continuous health integration is missing")
        adapters = self.sample_adapters()
        adapters[1].update(IPv6Address="2001:db8::6", IPv6Gateway="fe80::1", LinkSpeedMbps=866)
        monitor = Mock()
        self.window.health_monitor = monitor
        monitor.snapshot.return_value = {6: {"health": "degraded", "latency_ms": 24.5,
                                            "loss_percent": 12.5, "message": "TCP connect probe"}}
        from network_monitor import paths_from_adapters
        paths = paths_from_adapters(adapters)
        monitor.healthy_paths.return_value = paths
        self.window.apply_snapshot(adapters, [])
        self.window.apply_snapshot(adapters, [])
        monitor.update_paths.assert_called_once_with(paths)
        engine = self.activate_fake_boost(adapters)
        monitor.healthy_paths.return_value = paths[:1]
        self.window.update_health()
        self.assertTrue(self.window.boost_active)
        self.assertFalse(engine.stopped)
        self.assertEqual(engine.paths, paths[:1])
        card = self.window._adapter_cards[6]
        self.assertIn("24.5", card.health_label.text())
        self.assertIn("12.5", card.health_label.text())
        self.assertIn("TCP", card.health_label.text())
        self.assertIn("2001:db8::6", card.detail_label.text())
        self.assertIn("fe80::1", card.detail_label.text())
        self.assertIn("866", card.detail_label.text())
        self.assertIn("Gateway ICMP", self.window.health_note.text())
        self.assertIn("determine routing eligibility", self.window.health_note.text())

    def test_smoke_entrypoint_renders_passive_ui_using_isolated_settings(self):
        import json
        import subprocess
        import main
        from PySide6.QtGui import QImage
        self.assertTrue(callable(getattr(main, "run_application", None)), "A passive smoke entrypoint is missing")
        output = Path(self.directory.name) / "smoke.json"
        screenshot = Path(self.directory.name) / "smoke.png"
        wrapper = """
import sys
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0, sys.argv[1])
import main
from PySide6.QtCore import QSettings as RealSettings

def isolated_settings(*args, **kwargs):
    if len(args) != 2 or args[1] != RealSettings.Format.IniFormat:
        raise AssertionError('Smoke attempted real application QSettings')
    return RealSettings(*args, **kwargs)

def forbidden(*args, **kwargs):
    raise AssertionError('Passive smoke attempted external state mutation')

with patch('main.QSettings', side_effect=isolated_settings) as factory, patch('main.set_login_start', side_effect=forbidden), patch('main.recover_pending_system_proxy', side_effect=forbidden), patch('main.SystemProxyLease.acquire', side_effect=forbidden), patch('main.TunManager.start', side_effect=forbidden), patch('main.LocalProxyEngine.start', side_effect=forbidden):
    factory.Format = RealSettings.Format
    raise SystemExit(main.run_application(['--smoke-test', '--smoke-output', sys.argv[2], '--smoke-screenshot', sys.argv[3]]))
"""
        result = subprocess.run([sys.executable, "-c", wrapper, str(Path(main.__file__).parent), str(output), str(screenshot)],
                                capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        data = json.loads(output.read_text(encoding="utf-8"))
        self.assertEqual(data["version"], main.APP_VERSION)
        self.assertTrue(data["passive"])
        self.assertEqual(data["mode"], "system_proxy")
        self.assertTrue(data["window_visible"])
        self.assertTrue(data["verified"])
        self.assertFalse(data["proxy_running"])
        self.assertFalse(data["tun_running"])
        self.assertEqual(data["settings_keys"], [])
        image = QImage(str(screenshot))
        self.assertFalse(image.isNull())
        self.assertGreater(image.width(), 700)
        self.assertGreater(image.height(), 500)

    def test_active_copy_describes_selected_mode_and_single_flow_limit(self):
        self.activate_fake_boost(self.sample_adapters()[:1])
        self.window.update_mode_ui()
        self.assertIn("no aggregation", self.window.boost_hint.text().lower())
        self.assertNotIn("host stays", self.window.engine_text.text().lower())
        self.window.boost_active = False
        self.window.set_routing_mode("tun")
        self.window.boost_active = True
        self.window.update_mode_ui()
        self.assertIn("TUN", self.window.engine_text.text())
        self.assertIn("Windows proxy", self.window.engine_text.text())
        self.assertIn("weighted", self.window.engine_text.text().lower())
        self.window.apply_snapshot([], [])
        self.assertIn("waiting", self.window.boost_hint.text().lower())

    def test_tun_stop_message_reports_cleanup_instead_of_untouched_routes(self):
        from unittest.mock import Mock
        self.activate_fake_boost(self.sample_adapters())
        self.window.routing_mode = "tun"
        self.window.tun_manager = Mock()
        with patch.object(self.window.tray, "showMessage") as notice:
            self.assertTrue(self.window.stop_boost())
        message = notice.call_args.args[1]
        self.assertIn("TUN capture stopped", message)
        self.assertNotIn("routes and DNS were not changed", message)

    def test_tun_cleanup_failure_keeps_listeners_and_allows_stop_retry(self):
        from unittest.mock import Mock
        engine = self.activate_fake_boost(self.sample_adapters())
        self.window.routing_mode = "tun"
        sidecar = Mock(); sidecar.running = True
        sidecar.stop.side_effect = RuntimeError("sidecar cleanup denied")
        self.window.tun_manager = sidecar
        try:
            stopped = self.window.stop_boost()
        except RuntimeError:
            sidecar.stop.side_effect = None
            self.fail("TUN cleanup exceptions must be reported as a safe, retryable Stop failure")
        self.assertFalse(stopped)
        self.assertTrue(self.window.boost_active)
        self.assertFalse(engine.stopped)
        self.assertIs(self.window.tun_manager, sidecar)
        self.assertIn("cleanup denied", self.window.diagnostics_label.text())
        sidecar.stop.side_effect = None
        self.assertTrue(self.window.stop_boost())
        self.assertTrue(engine.stopped)

    def test_false_tun_cleanup_is_reported_and_remains_retryable(self):
        from unittest.mock import Mock
        engine = self.activate_fake_boost(self.sample_adapters())
        self.window.routing_mode = "tun"
        sidecar = Mock(); sidecar.stop.return_value = False; sidecar.running = False
        sidecar.diagnostics = "Owned TUN routes remain; cleanup read-back failed"
        self.window.tun_manager = sidecar
        self.assertFalse(self.window.stop_boost(), "Unverified TUN cleanup was incorrectly reported as successful")
        self.assertFalse(engine.stopped)
        self.assertIs(self.window.tun_manager, sidecar)
        self.assertIn("routes remain", self.window.diagnostics_label.text())
        sidecar.stop.return_value = True
        self.assertTrue(self.window.stop_boost())
        self.assertTrue(engine.stopped)

    def test_process_exit_cleanup_restores_before_closing_without_qt_calls(self):
        from unittest.mock import Mock
        self.assertTrue(hasattr(self.window, "emergency_cleanup"), "Non-GUI process exit cleanup is missing")
        engine = self.activate_fake_boost(self.sample_adapters())
        events = []
        original_stop = engine.stop
        engine.stop = lambda: events.append("listeners") or original_stop()
        lease = Mock(); lease.release.side_effect = lambda: (events.append("restore") or True, "restored")
        self.window.proxy_lease = lease
        self.window.system_proxy_managed = True
        self.window.proxy_guardian = self.guardian
        self.guardian.cancel.side_effect = lambda: (events.append("guardian") or True, "")
        with patch.object(self.window, "update_mode_ui", side_effect=AssertionError("Qt must not be touched at interpreter exit")):
            self.assertTrue(self.window.emergency_cleanup())
            self.assertTrue(self.window.emergency_cleanup())
        self.assertEqual(events, ["restore", "guardian", "listeners"])
        self.assertFalse(self.window.boost_active)
        self.assertIsNone(self.window.proxy_guardian)
        self.assertTrue(engine.stopped)

    def test_dead_guardian_restores_proxy_before_stopping_listeners(self):
        from unittest.mock import Mock
        engine = self.activate_fake_boost(self.sample_adapters())
        self.window.system_proxy_managed = True
        self.window.proxy_guardian = self.guardian
        self.guardian.ensure_running.side_effect = OSError("watchdog process exited")
        lease = Mock(); lease.release.return_value = (True, "restored")
        self.window.proxy_lease = lease
        self.window.update_health()
        self.assertFalse(self.window.boost_active, "Routing continued to manage the system proxy without a live guardian")
        self.assertTrue(engine.stopped)
        lease.release.assert_called_once()
        self.assertIn("guardian", self.window.diagnostics_label.text().lower())

    def test_failed_proxy_restore_keeps_listener_and_recovery_diagnostic(self):
        from unittest.mock import Mock
        engine = self.activate_fake_boost(self.sample_adapters())
        self.window.system_proxy_managed = True
        lease = Mock(); lease.release.return_value = (False, "registry access denied")
        self.window.proxy_lease = lease
        self.assertFalse(self.window.stop_boost())
        self.window.update_health()
        self.assertFalse(engine.stopped)
        self.assertTrue(self.window.boost_active)
        self.assertIn("RECOVERY", self.window.engine_badge.text())
        self.assertIn("access denied", self.window.diagnostics_label.text())
        lease.release.return_value = (True, "restored")
        self.assertTrue(self.window.stop_boost())
        self.assertTrue(engine.stopped)

    def test_unexpected_tun_exit_clears_active_state_and_keeps_diagnostic(self):
        from unittest.mock import Mock
        engine = self.activate_fake_boost(self.sample_adapters())
        self.window.routing_mode = "tun"
        sidecar = Mock(); sidecar.running = False; sidecar.diagnostics = "sing-box exited with code 9"
        self.window.tun_manager = sidecar
        self.window.update_health()
        self.assertFalse(self.window.boost_active)
        self.assertTrue(engine.stopped)
        self.assertIsNone(self.window.tun_manager)
        self.assertIn("code 9", self.window.diagnostics_label.text())
        self.window.update_health()
        self.assertIn("unexpected", self.window.diagnostics_label.text().lower())

    def test_failed_tun_start_with_failed_cleanup_retains_retryable_state(self):
        from unittest.mock import Mock
        self.window.apply_snapshot(self.sample_adapters(), [])
        self.window.set_routing_mode("tun")
        sidecar = Mock(); sidecar.running = True
        sidecar.start.side_effect = RuntimeError("startup failed")
        sidecar.stop.side_effect = RuntimeError("cleanup failed")
        engine = Mock()
        with patch("main.LocalProxyEngine", return_value=engine), \
             patch("main.TunManager", return_value=sidecar), \
             patch("main.is_admin", return_value=True), \
             patch("main.runtime_status", return_value=(True, "verified")), \
             patch("main.QMessageBox.warning"):
            try:
                self.window.start_boost()
            except RuntimeError:
                sidecar.stop.side_effect = None
                self.fail("A failed TUN rollback must retain safe retryable routing state")
        self.assertTrue(self.window.boost_active)
        self.assertIs(self.window.proxy_engine, engine)
        self.assertIs(self.window.tun_manager, sidecar)
        self.assertFalse(self.window.system_proxy_managed)
        engine.stop.assert_not_called()
        self.assertIn("cleanup failed", self.window.diagnostics_label.text())
        sidecar.stop.side_effect = None
        self.assertTrue(self.window.stop_boost())

    def test_failed_tun_start_cleans_sidecar_without_proxy_recovery(self):
        from unittest.mock import Mock
        self.window.apply_snapshot(self.sample_adapters(), [])
        self.window.set_routing_mode("tun")
        sidecar = Mock(); sidecar.start.side_effect = RuntimeError("sidecar failed")
        engine = Mock(); lease = Mock(); self.window.proxy_lease = lease
        with patch("main.LocalProxyEngine", return_value=engine), \
             patch("main.TunManager", return_value=sidecar), \
             patch("main.is_admin", return_value=True), \
             patch("main.runtime_status", return_value=(True, "verified")), \
             patch("main.recover_pending_system_proxy", return_value=(True, "")) as recovery, \
             patch("main.QMessageBox.warning"):
            self.window.start_boost()
        recovery.assert_not_called()
        sidecar.stop.assert_called_once()
        engine.stop.assert_called_once()
        self.assertIsNone(self.window.tun_manager)
        self.assertFalse(self.window.boost_active)
        lease.acquire.assert_not_called()

    def test_false_tun_start_is_not_reported_as_active(self):
        from unittest.mock import Mock
        self.window.apply_snapshot(self.sample_adapters(), [])
        self.window.set_routing_mode("tun")
        sidecar = Mock(); sidecar.start.return_value = False; sidecar.running = False
        sidecar.diagnostics = "TUN preflight rejected configuration"
        sidecar.stop.return_value = True
        engine = Mock()
        with patch("main.LocalProxyEngine", return_value=engine), patch("main.TunManager", return_value=sidecar), patch("main.is_admin", return_value=True), patch("main.runtime_status", return_value=(True, "verified")), patch("main.QMessageBox.warning"):
            self.window.start_boost()
        self.assertFalse(self.window.boost_active, "Failed TUN preflight was incorrectly reported as active")
        self.assertIsNone(self.window.tun_manager)
        engine.stop.assert_called_once()

    def test_tun_preflight_requires_manual_admin_and_verified_runtime(self):
        from unittest.mock import Mock
        self.window.apply_snapshot(self.sample_adapters(), [])
        self.window.set_routing_mode("tun")
        self.window.proxy_lease = Mock()
        for admin, ready in ((False, True), (True, False)):
            with self.subTest(admin=admin, runtime=ready), \
                 patch("main.is_admin", return_value=admin), \
                 patch("main.runtime_status", return_value=(ready, "runtime missing")), \
                 patch("main.LocalProxyEngine") as engine, \
                 patch("main.QMessageBox.information"):
                self.window.start_boost()
                self.assertFalse(self.window.boost_active)
                engine.assert_not_called()
                self.window.proxy_lease.acquire.assert_not_called()

    def test_tun_start_never_takes_over_wininet_and_stops_sidecar_first(self):
        from unittest.mock import Mock
        self.window.apply_snapshot(self.sample_adapters(), [])
        self.window.set_routing_mode("tun")
        engine = Mock(); lease = Mock(); sidecar = Mock()
        sidecar.running = True; sidecar.diagnostics = "running"
        self.window.proxy_lease = lease
        events = []
        sidecar.stop.side_effect = lambda: events.append("tun")
        engine.stop.side_effect = lambda: events.append("listeners")
        with patch("main.LocalProxyEngine", return_value=engine), \
             patch("main.TunManager", return_value=sidecar, create=True) as tun, \
             patch("main.is_admin", return_value=True, create=True), \
             patch("main.runtime_status", return_value=(True, "verified"), create=True):
            self.window.start_boost()
        self.assertTrue(self.window.boost_active)
        lease.acquire.assert_not_called()
        self.assertIs(self.window.tun_manager, sidecar)
        self.assertEqual(tun.call_args.kwargs["bypass_subnets"], self.window.bypass_rules.subnets)
        self.assertEqual(tun.call_args.kwargs["bypass_processes"], self.window.bypass_rules.processes)
        self.assertFalse(self.window.system_proxy_managed)
        self.assertTrue(self.window.stop_boost())
        lease.release.assert_not_called()
        self.assertEqual(events, ["tun", "listeners"])

    def test_system_proxy_guardian_is_armed_before_acquire_and_disarmed_after_restore(self):
        from unittest.mock import Mock
        self.assertTrue(hasattr(self.window, "proxy_guardian"), "The GUI does not integrate its crash guardian")
        self.window.apply_snapshot(self.sample_adapters()[:1], [])
        events = []
        engine = Mock(); engine.start.side_effect = lambda: events.append("listeners-open")
        engine.stop.side_effect = lambda: events.append("listeners-close")
        lease = Mock(); lease.acquire.side_effect = lambda: events.append("acquire") or "managed"
        lease.release.side_effect = lambda: (events.append("restore") or True, "restored")
        self.guardian.cancel.side_effect = lambda: (events.append("guardian-stop") or True, "")
        with patch("main.start_proxy_guardian", side_effect=lambda settings: events.append("guardian") or self.guardian), patch("main.SystemProxyLease", return_value=lease) as lease_factory, patch("main.LocalProxyEngine", return_value=engine):
            self.window.start_boost()
            self.assertTrue(self.window.boost_active)
            self.assertIs(self.window.proxy_guardian, self.guardian)
            lease_factory.assert_called_with(self.guardian.settings)
            self.assertTrue(self.window.stop_boost())
        self.assertEqual(events, ["listeners-open", "guardian", "acquire", "restore", "guardian-stop", "listeners-close"])
        self.assertIsNone(self.window.proxy_guardian)

    def test_system_proxy_start_uses_selected_policy_and_restore_precedes_stop(self):
        from unittest.mock import Mock
        self.window.apply_snapshot(self.sample_adapters()[:1], [])
        self.window.algorithm_combo.setCurrentIndex(self.window.algorithm_combo.findData("least_loaded"))
        self.window.affinity_checkbox.setChecked(True)
        engine = Mock()
        lease = Mock()
        lease.acquire.return_value = "managed"
        lease.release.return_value = (True, "restored")
        self.window.proxy_lease = lease
        events = []
        lease.release.side_effect = lambda: (events.append("restore") or True, "restored")
        engine.stop.side_effect = lambda: events.append("listeners")
        with patch("main.LocalProxyEngine", return_value=engine) as constructor, patch("main.SystemProxyLease", return_value=lease):
            self.window.start_boost()
        self.assertTrue(self.window.boost_active)
        self.assertTrue(self.window.system_proxy_managed)
        self.assertEqual(constructor.call_args.kwargs.get("strategy"), "least_loaded")
        self.assertTrue(constructor.call_args.kwargs.get("host_affinity"))
        self.assertIs(constructor.call_args.kwargs.get("bypass_rules"), self.window.bypass_rules)
        self.assertIsNotNone(constructor.call_args.kwargs.get("process_resolver"))
        self.assertEqual(constructor.call_args.kwargs["primary_path"].interface_index, 16)
        self.assertTrue(self.window.stop_boost())
        self.assertEqual(events, ["restore", "listeners"])

    def test_mode_algorithm_controls_persist_and_require_stop(self):
        self.assertTrue(hasattr(self.window, "mode_combo"), "Dashboard needs routing mode controls")
        self.window.mode_combo.setCurrentIndex(self.window.mode_combo.findData("tun"))
        self.window.algorithm_combo.setCurrentIndex(self.window.algorithm_combo.findData("least_loaded"))
        self.window.affinity_checkbox.setChecked(True)
        self.assertEqual(self.settings.value("routingMode"), "tun")
        self.assertEqual(self.settings.value("algorithm"), "least_loaded")
        self.assertTrue(self.settings.value("hostAffinity", type=bool))
        other = MainWindow(settings=self.settings)
        try:
            self.assertEqual(other.mode_combo.currentData(), "tun")
            self.assertEqual(other.algorithm_combo.currentData(), "least_loaded")
            self.assertTrue(other.affinity_checkbox.isChecked())
        finally:
            other._tray_exit = True
            other.close()
        self.activate_fake_boost(self.sample_adapters())
        self.window.update_mode_ui()
        self.assertFalse(self.window.mode_combo.isEnabled())
        self.assertFalse(self.window.algorithm_combo.isEnabled())
        self.assertFalse(self.window.affinity_checkbox.isEnabled())
        self.assertTrue(all(not action.isEnabled() for action in self.window.tray_mode_actions.values()))
        self.window.set_routing_mode("system_proxy")
        self.assertEqual(self.window.mode_combo.currentData(), "tun")

    def test_signin_launch_is_opt_in_without_registration_on_open(self):
        self.assertFalse(self.window.login_checkbox.isChecked(), "A fresh passive dashboard must not opt into sign-in launch")
        with patch("main.set_login_start", return_value=True) as registration:
            self.window.login_checkbox.setChecked(True)
        registration.assert_called_once_with(True)
        self.assertTrue(self.settings.value("launchAtLogin", type=bool))

    def test_injected_settings_are_used_without_startup_mutation(self):
        from PySide6.QtCore import QSettings
        import tempfile
        scratch = os.environ["TMPDIR"]
        with tempfile.TemporaryDirectory(dir=scratch) as directory:
            settings = QSettings(str(Path(directory) / "app.ini"), QSettings.Format.IniFormat)
            settings.setValue("launchAtLogin", False)
            with patch("main.set_login_start") as startup:
                window = MainWindow(settings=settings)
                try:
                    self.assertIs(window.settings, settings)
                    self.assertFalse(window.boost_active)
                    self.assertFalse(window.login_checkbox.isChecked())
                    startup.assert_not_called()
                    self.assertEqual(settings.allKeys(), ["launchAtLogin"])
                finally:
                    window._tray_exit = True
                    window.close()

    def test_startup_remains_passive_and_detects_both_ready_paths(self):
        self.window.apply_snapshot(self.sample_adapters(), [])

        self.assertTrue(self.window._eligible)
        self.assertFalse(self.window.boost_active)
        self.assertEqual(self.window._ready_kinds, {"Ethernet", "Wi-Fi"})

    def test_adapter_loss_updates_new_flows_without_stopping_proxy(self):
        adapters = self.sample_adapters()
        engine = self.activate_fake_boost(adapters)
        adapters[1]["Status"] = "Disconnected"
        adapters[1]["IPv4Address"] = ""
        adapters[1]["IPv4Gateway"] = ""

        self.window.apply_snapshot(adapters, [])

        self.assertFalse(engine.stopped)
        self.assertTrue(self.window.boost_active)
        self.assertEqual([p.interface_index for p in engine.paths], [16])

    def test_adapter_identity_change_updates_new_flows_without_stopping_proxy(self):
        adapters = self.sample_adapters()
        engine = self.activate_fake_boost(adapters)
        adapters[1]["IPv4Address"] = "192.168.1.99"

        self.window.apply_snapshot(adapters, [])

        self.assertFalse(engine.stopped)
        self.assertTrue(self.window.boost_active)
        self.assertEqual(engine.paths[1].ipv4_address, "192.168.1.99")

    def test_warp_activation_warns_without_stopping_proxy(self):
        adapters = self.sample_adapters()
        engine = self.activate_fake_boost(adapters)
        adapters.append({
            "Name": "CloudflareWARP",
            "InterfaceDescription": "Cloudflare WARP Interface",
            "Status": "Up",
            "HardwareInterface": False,
        })

        self.window.apply_snapshot(adapters, [])

        self.assertFalse(engine.stopped)
        self.assertTrue(self.window.boost_active)
        self.assertIn("untested", self.window.warp_label.text().lower())
        self.assertEqual(self.window.adapter_layout.count(), 3)

    def test_single_ipv6_path_is_eligible_without_claiming_aggregation(self):
        adapter = self.sample_adapters()[1]
        adapter.update(IPv4Address="", IPv4Gateway="", IPv6Address="2001:db8::6", IPv6Gateway="fe80::1")
        self.window.apply_snapshot([adapter], [])
        self.assertTrue(self.window._eligible)
        self.assertEqual(self.window._boost_paths[0].ipv6_address, "2001:db8::6")
        self.assertIn("no aggregation", self.window.boost_hint.text().lower())

    def test_zero_paths_keeps_listeners_active_for_recovery(self):
        engine = self.activate_fake_boost(self.sample_adapters())
        self.window.apply_snapshot([], [])
        self.assertTrue(self.window.boost_active)
        self.assertFalse(engine.stopped)
        self.assertEqual(engine.paths, [])

    def test_close_keeps_boost_running_when_tray_is_available(self):
        engine = self.activate_fake_boost(self.sample_adapters())
        with patch.object(QSystemTrayIcon, "isSystemTrayAvailable", return_value=True):
            self.window.close()
        self.assertFalse(engine.stopped)
        self.assertTrue(self.window.boost_active)
        self.assertTrue(self.window.isHidden())

    def test_close_stops_boost_even_without_a_system_tray(self):
        adapters = self.sample_adapters()
        engine = self.activate_fake_boost(adapters)
        with patch.object(QSystemTrayIcon, "isSystemTrayAvailable", return_value=False):
            self.window.close()

        self.assertTrue(engine.stopped)
        self.assertFalse(self.window.boost_active)


if __name__ == "__main__":
    unittest.main()
