from __future__ import annotations

import os
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from PySide6.QtCore import QSettings
from PySide6.QtWidgets import QApplication
from main import MainWindow
import proxy_guardian
import proxy_settings
from test_proxy_guardian import kernel_api
from test_proxy_settings import FakeWinreg


@unittest.skipUnless(sys.platform == "win32", "Windows DPAPI and recovery locks are required")
class ProxyCleanupStateTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self):
        self.directory = tempfile.TemporaryDirectory(dir=os.environ["TMPDIR"])
        self.addCleanup(self.directory.cleanup)
        self.registry = FakeWinreg({"ProxyOverride": ("intranet", FakeWinreg.REG_SZ)})
        self.original = dict(self.registry.values)
        for patcher in (patch.dict(sys.modules, {"winreg": self.registry}),
                        patch.object(proxy_settings, "_notify_windows", return_value=True)):
            patcher.start()
            self.addCleanup(patcher.stop)
        settings = QSettings(str(Path(self.directory.name) / "app.ini"), QSettings.Format.IniFormat)
        self.window = MainWindow(settings=settings, smoke_test=True)
        self.addCleanup(self.close_window)
        self.events = []
        self.path = Path(self.directory.name) / "recovery.lease"
        recovery = proxy_guardian.FileRecoverySettings(self.path, lease_token="e" * 32)
        process = SimpleNamespace(returncode=None)
        process.poll = lambda: process.returncode
        cancel = kernel_api().CreateEventW(None, True, False, None)
        self.guardian = proxy_guardian.ProxyGuardian(process, cancel, recovery, "e" * 32)
        self.window.proxy_guardian = self.guardian
        self.window.proxy_lease = proxy_settings.SystemProxyLease(recovery)
        self.assertEqual(self.window.proxy_lease.acquire(), "managed")
        self.window.system_proxy_managed = True
        self.window.boost_active = True
        self.window.proxy_engine = SimpleNamespace(stop=self.close_listener)
        process.returncode = 2
        failed, warning = self.guardian.cancel()
        self.assertFalse(failed)
        self.window._recovery_attention = True
        self.window._runtime_diagnostic = warning

    def close_listener(self):
        self.assertEqual(self.registry.values, self.original, "Listeners closed before restoration readback")
        self.assertFalse(self.path.exists(), "Listeners closed before journal removal readback")
        self.events.append("listeners-closed")

    def close_window(self):
        # No real registry or network listeners are created by this fixture.
        self.window.emergency_cleanup()
        self.window._tray_exit = True
        self.window.close()
        self.app.processEvents()

    def test_emergency_cleanup_settles_failed_real_guardian_without_qt_calls(self):
        with patch.object(self.window, "update_mode_ui", side_effect=AssertionError("Qt touched at process exit")):
            self.assertTrue(self.window.emergency_cleanup())
            self.assertTrue(self.window.emergency_cleanup())
        self.assertEqual(self.events, ["listeners-closed"])
        self.assertFalse(self.window.boost_active)
        self.assertIsNone(self.window.proxy_guardian)
        self.assertIn("failed", self.window._runtime_diagnostic)
        self.assertIn("verified", self.window._runtime_diagnostic)

    def test_explicit_close_accepts_after_failed_real_guardian_is_settled(self):
        self.window._tray_exit = True
        self.assertTrue(self.window.close())
        self.assertTrue(self.window._closing)
        self.assertEqual(self.events, ["listeners-closed"])
        self.assertIn("verified", self.window._runtime_diagnostic)

    def test_stop_keeps_listeners_when_real_guardian_journal_is_corrupt(self):
        encoded = self.path.read_text(encoding="ascii")
        self.guardian.settings.setValue(proxy_settings.LEASE_KEY, "corrupt-record")
        self.guardian.settings.sync()
        self.assertFalse(self.window.stop_boost())
        self.assertFalse(self.window.emergency_cleanup())
        self.assertFalse(self.guardian.cancel()[0])
        self.assertEqual(self.events, [])
        self.assertTrue(self.window.boost_active)
        self.assertIs(self.window.proxy_guardian, self.guardian)
        self.assertEqual(self.path.read_text(), "corrupt-record")
        self.guardian.settings.setValue(proxy_settings.LEASE_KEY, encoded)
        self.guardian.settings.sync()
        self.assertTrue(self.window.stop_boost())

    def test_unknown_journal_safety_keeps_listeners_after_verified_release(self):
        self.assertTrue(self.window.proxy_lease.release()[0])
        self.window.system_proxy_managed = False
        recovery = self.guardian.settings
        cases = (
            ("lock", patch.object(recovery, "locked", side_effect=PermissionError("lock denied"))),
            ("sync", patch.object(recovery, "sync", side_effect=OSError("sync denied"))),
            ("status", patch.object(recovery, "status", return_value=recovery.Status.AccessError)),
            ("read", patch.object(recovery, "value", side_effect=PermissionError("read denied"))),
        )
        for name, patcher in cases:
            with self.subTest(operation=name), patcher:
                self.assertFalse(self.window.stop_boost())
                self.assertFalse(self.window.emergency_cleanup())
                self.assertEqual(self.events, [])
                self.assertIs(self.window.proxy_guardian, self.guardian)
                self.assertIn("unknown", self.window._runtime_diagnostic)
        self.assertTrue(self.window.stop_boost())
        self.assertIn("verified", self.window._runtime_diagnostic)

    def test_stop_settles_failed_real_guardian_and_retains_warning(self):
        self.assertTrue(self.window.stop_boost())
        self.assertEqual(self.events, ["listeners-closed"])
        self.assertFalse(self.window.boost_active)
        self.assertFalse(self.window._recovery_attention)
        self.assertIsNone(self.window.proxy_guardian)
        self.assertIn("guardian", self.window._runtime_diagnostic.lower())
        self.assertIn("failed", self.window._runtime_diagnostic)
        self.assertIn("verified", self.window.diagnostics_label.text())
        self.assertTrue(self.window.stop_boost())
        self.assertEqual(self.events, ["listeners-closed"])


if __name__ == "__main__":
    unittest.main()
