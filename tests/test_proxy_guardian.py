from __future__ import annotations

import sys
import ctypes
import json
import os
import subprocess
import tempfile
import threading
import time
import unittest
from ctypes import wintypes
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import proxy_settings
from test_proxy_settings import FakeKey, FakeSettings, FakeWinreg

try:
    import proxy_guardian
except ModuleNotFoundError:
    proxy_guardian = None


def kernel_api():
    api = ctypes.WinDLL("Kernel32.dll", use_last_error=True)
    api.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    api.OpenProcess.restype = wintypes.HANDLE
    api.CreateEventW.argtypes = [wintypes.LPVOID, wintypes.BOOL, wintypes.BOOL, wintypes.LPCWSTR]
    api.CreateEventW.restype = wintypes.HANDLE
    api.SetEvent.argtypes = [wintypes.HANDLE]
    api.SetEvent.restype = wintypes.BOOL
    api.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
    api.WaitForSingleObject.restype = wintypes.DWORD
    api.CloseHandle.argtypes = [wintypes.HANDLE]
    api.CloseHandle.restype = wintypes.BOOL
    return api


class FileWinreg(FakeWinreg):
    """Subprocess registry double: NEVER imports or accesses real winreg."""

    def __init__(self, path):
        super().__init__()
        self.path = Path(path)

    def _read(self):
        return {name: tuple(entry) for name, entry in json.loads(self.path.read_text()).items()}

    def _write(self, values):
        temporary = self.path.with_suffix(".tmp")
        temporary.write_text(json.dumps(values))
        os.replace(temporary, self.path)

    def OpenKey(self, root, path, reserved, access):
        if root is not self.HKEY_CURRENT_USER or path != proxy_settings.REG_PATH:
            raise AssertionError("The test registry scope is isolated")
        return FakeKey(self._read())

    def QueryValueEx(self, key, name):
        key.values = self._read()
        return super().QueryValueEx(key, name)

    def SetValueEx(self, key, name, reserved, value_type, value):
        key.values = self._read()
        super().SetValueEx(key, name, reserved, value_type, value)
        self._write(key.values)

    def DeleteValue(self, key, name):
        key.values = self._read()
        super().DeleteValue(key, name)
        self._write(key.values)


def isolated_command(registry_path):
    source_command = proxy_guardian._guardian_command

    def command(*args):
        original = source_command(*args)
        return [sys.executable, str(Path(__file__).resolve()), "--isolated-guardian", str(registry_path),
                *original[original.index("--proxy-guardian"):]]

    return command


def isolated_parent(directory):
    directory = Path(directory)
    registry_path = directory / "registry.json"
    sys.modules["winreg"] = FileWinreg(registry_path)
    proxy_settings._notify_windows = lambda: True
    with patch.object(proxy_guardian, "_guardian_command", side_effect=isolated_command(registry_path)):
        guardian = proxy_guardian.start_proxy_guardian(FakeSettings(), record_path=directory / "lease.bin")
    lease = proxy_settings.SystemProxyLease(guardian.settings)
    lease.acquire()
    (directory / "parent-ready.json").write_text(json.dumps({"guardian_pid": guardian.process.pid,
                                                           "token": guardian.token}))
    time.sleep(60)
    lease.release()
    guardian.cancel()


@unittest.skipUnless(sys.platform == "win32", "Windows process handles/DPAPI are required")
class ProxyGuardianTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(dir=os.environ["TMPDIR"])
        self.addCleanup(self.temp.cleanup)
        self.directory = Path(self.temp.name)
        self.registry = FakeWinreg({"ProxyOverride": ("intranet", FakeWinreg.REG_SZ)})
        self.patches = [
            patch.dict(sys.modules, {"winreg": self.registry}),
            patch.object(proxy_settings, "_notify_windows", return_value=True),
        ]
        for patcher in self.patches:
            patcher.start()
            self.addCleanup(patcher.stop)

    def test_empty_existing_journal_is_corrupt_not_verified_absence(self):
        from unittest.mock import Mock
        path = self.directory / "empty.lease"
        settings = proxy_guardian.FileRecoverySettings(path, lease_token="f" * 32)
        lease = proxy_settings.SystemProxyLease(settings)
        self.assertEqual(lease.acquire(), "managed")
        applied = dict(self.registry.values)
        path.write_bytes(b"")
        process = Mock(); process.poll.return_value = 2; process.returncode = 2
        guardian = proxy_guardian.ProxyGuardian(process, None, settings, "f" * 32)
        guardian._cancel_result = (False, "guardian failed")
        safe, message = guardian.cancel()
        self.assertFalse(safe, "A truncated recovery journal was treated as verified absence")
        self.assertTrue(message)
        recovered, recovery_message = proxy_settings.recover_pending_system_proxy(settings)
        self.assertFalse(recovered)
        self.assertTrue(recovery_message, "Startup did not report the corrupt empty journal")
        self.assertEqual(self.registry.values, applied)
        self.assertTrue(path.exists())
        self.assertEqual(path.stat().st_size, 0)

    def test_parent_process_handle_death_restores_owned_values(self):
        self.assertTrue(hasattr(proxy_guardian, "run_proxy_guardian"), "The parent-death cleanup entry point is missing")
        path = self.directory / "lease.bin"
        settings = proxy_guardian.FileRecoverySettings(path, lease_token="b" * 32)
        original = dict(self.registry.values)
        proxy_settings.SystemProxyLease(settings).acquire()
        parent = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"],
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.addCleanup(lambda: (parent.kill() if parent.poll() is None else None, parent.wait()))
        api = kernel_api()
        parent_handle = api.OpenProcess(0x00101000, False, parent.pid)
        cancel = api.CreateEventW(None, True, False, None)
        ready = api.CreateEventW(None, True, False, None)
        for handle in (parent_handle, cancel, ready):
            self.assertTrue(handle)
            self.addCleanup(api.CloseHandle, handle)
        results = []
        worker = threading.Thread(target=lambda: results.append(proxy_guardian.run_proxy_guardian(
            parent_handle, cancel, ready, path, "b" * 32
        )), daemon=True)
        worker.start()
        self.assertEqual(api.WaitForSingleObject(ready, 5000), 0)
        self.assertTrue(worker.is_alive(), "Cleanup must wait for the actual process handle")
        parent.kill()
        parent.wait(timeout=5)
        worker.join(timeout=5)

        self.assertFalse(worker.is_alive())
        self.assertEqual(results, [0])
        self.assertEqual(self.registry.values, original)
        self.assertFalse(path.exists())

    def test_cancel_event_does_not_abandon_a_still_owned_lease(self):
        path = self.directory / "lease.bin"
        settings = proxy_guardian.FileRecoverySettings(path, lease_token="c" * 32)
        original = dict(self.registry.values)
        proxy_settings.SystemProxyLease(settings).acquire()
        api = kernel_api()
        parent = api.OpenProcess(0x00101000, False, __import__("os").getpid())
        cancel = api.CreateEventW(None, True, True, None)
        ready = api.CreateEventW(None, True, False, None)
        for handle in (parent, cancel, ready):
            self.assertTrue(handle)
            self.addCleanup(api.CloseHandle, handle)

        code = proxy_guardian.run_proxy_guardian(parent, cancel, ready, path, "c" * 32)

        self.assertEqual(code, 0)
        self.assertEqual(self.registry.values, original)
        self.assertFalse(path.exists())

    def test_started_child_waits_until_normal_cancellation(self):
        self.assertTrue(hasattr(proxy_guardian, "start_proxy_guardian"), "The subprocess startup API is missing")
        path = self.directory / "lease.bin"
        guardian = proxy_guardian.start_proxy_guardian(FakeSettings(), record_path=path)
        self.addCleanup(lambda: guardian.cancel() if guardian.process.poll() is None else None)

        self.assertIsNone(guardian.process.poll())
        self.assertEqual(guardian.settings.path, path.resolve())
        self.assertRegex(guardian.token, r"\A[0-9a-f]{32}\Z")
        self.assertEqual(guardian.settings.lease_token, guardian.token)
        self.assertFalse(path.exists())
        stopped, message = guardian.cancel()

        self.assertTrue(stopped, message)
        self.assertEqual(guardian.process.wait(timeout=5), 0)
        self.assertFalse(path.exists())
        self.assertEqual(guardian.cancel(), (True, ""))

    def test_actual_guardian_subprocess_recovers_after_abrupt_parent_death(self):
        registry_path = self.directory / "registry.json"
        original = dict(self.registry.values)
        registry_path.write_text(json.dumps(original))
        parent = subprocess.Popen([sys.executable, str(Path(__file__).resolve()), "--isolated-parent",
                                   str(self.directory)], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        self.addCleanup(lambda: (parent.kill() if parent.poll() is None else None, parent.communicate()))
        ready_path = self.directory / "parent-ready.json"
        deadline = time.monotonic() + 5
        while not ready_path.exists() and parent.poll() is None and time.monotonic() < deadline:
            time.sleep(0.01)
        if not ready_path.exists():
            parent.kill()
            _stdout, stderr = parent.communicate(timeout=5)
            self.fail(f"Isolated parent/guardian failed to start: {stderr.decode(errors='replace')}")
        ready = json.loads(ready_path.read_text())
        api = kernel_api()
        child_handle = api.OpenProcess(0x00101000, False, ready["guardian_pid"])
        self.assertTrue(child_handle)
        self.addCleanup(api.CloseHandle, child_handle)
        self.assertEqual(api.WaitForSingleObject(child_handle, 0), 258)
        self.assertNotEqual(FileWinreg(registry_path)._read(), original)

        parent.kill()
        parent.communicate(timeout=5)

        self.assertEqual(api.WaitForSingleObject(child_handle, 5000), 0)
        self.assertEqual(FileWinreg(registry_path)._read(), original)
        self.assertFalse((self.directory / "lease.bin").exists())
        self.assertEqual((self.directory / "guardian-result.txt").read_text(), "0")

    def test_normal_release_then_cancel_uses_an_actual_isolated_child(self):
        registry_path = self.directory / "registry.json"
        original = dict(self.registry.values)
        registry_path.write_text(json.dumps(original))
        registry = FileWinreg(registry_path)
        with patch.dict(sys.modules, {"winreg": registry}), patch.object(
            proxy_guardian, "_guardian_command", side_effect=isolated_command(registry_path)
        ):
            guardian = proxy_guardian.start_proxy_guardian(FakeSettings(), record_path=self.directory / "lease.bin")
            self.addCleanup(lambda: guardian.cancel() if guardian.process.poll() is None else None)
            lease = proxy_settings.SystemProxyLease(guardian.settings)
            lease.acquire()
            self.assertTrue(lease.release()[0])
            stopped, message = guardian.cancel()

        self.assertTrue(stopped, message)
        self.assertEqual(guardian.process.wait(timeout=5), 0)
        self.assertEqual(registry._read(), original)
        self.assertEqual((self.directory / "guardian-result.txt").read_text(), "0")

    def test_normal_cancel_refuses_to_disarm_an_active_lease(self):
        registry_path = self.directory / "registry.json"
        registry_path.write_text(json.dumps(self.registry.values))
        registry = FileWinreg(registry_path)
        with patch.dict(sys.modules, {"winreg": registry}), patch.object(
            proxy_guardian, "_guardian_command", side_effect=isolated_command(registry_path)
        ):
            guardian = proxy_guardian.start_proxy_guardian(FakeSettings(), record_path=self.directory / "lease.bin")
            lease = proxy_settings.SystemProxyLease(guardian.settings)
            lease.acquire()
            applied = registry._read()
            try:
                stopped, message = guardian.cancel()
                self.assertFalse(stopped)
                self.assertIn("release", message.lower())
                self.assertIsNone(guardian.process.poll())
                self.assertEqual(registry._read(), applied)
                self.assertTrue((self.directory / "lease.bin").exists())
            finally:
                lease.release()
                guardian.cancel()

    def test_application_settings_identity_selects_a_stable_isolated_file(self):
        self.assertTrue(hasattr(proxy_guardian, "proxy_recovery_settings"), "Stable next-launch recovery settings are missing")
        from PySide6.QtCore import QSettings

        first = QSettings(str(self.directory / "first.ini"), QSettings.Format.IniFormat)
        same = QSettings(str(self.directory / "first.ini"), QSettings.Format.IniFormat)
        other = QSettings(str(self.directory / "other.ini"), QSettings.Format.IniFormat)
        with patch.dict(os.environ, {"LOCALAPPDATA": str(self.directory)}):
            recovery = proxy_guardian.proxy_recovery_settings(first)
            self.assertEqual(recovery.path, proxy_guardian.proxy_recovery_settings(same).path)
            self.assertNotEqual(recovery.path, proxy_guardian.proxy_recovery_settings(other).path)
            self.assertTrue(recovery.path.is_relative_to(self.directory))
            guardian = proxy_guardian.start_proxy_guardian(first)
            self.addCleanup(guardian.cancel)
            self.assertEqual(guardian.settings.path, recovery.path)
            self.assertTrue(guardian.cancel()[0])
        self.assertFalse(first.contains(proxy_settings.LEASE_KEY))

    def test_recovery_file_lock_is_exclusive_across_processes(self):
        self.assertTrue(hasattr(proxy_guardian.FileRecoverySettings, "locked"), "A cross-process recovery lock is missing")
        path = self.directory / "lease.bin"
        settings = proxy_guardian.FileRecoverySettings(path)
        ready = self.directory / "lock-ready"
        acquired = self.directory / "lock-acquired"
        with settings.locked():
            with settings.locked():  # Acquisition rollback can re-enter recovery.
                child = subprocess.Popen([sys.executable, str(Path(__file__).resolve()), "--isolated-lock",
                                          str(path), str(ready), str(acquired)],
                                         stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                self.addCleanup(lambda: (child.kill() if child.poll() is None else None, child.communicate()))
                deadline = time.monotonic() + 5
                while not ready.exists() and child.poll() is None and time.monotonic() < deadline:
                    time.sleep(0.01)
                self.assertTrue(ready.exists())
                self.assertFalse(acquired.exists())
                self.assertIsNone(child.poll())
        _stdout, stderr = child.communicate(timeout=5)
        self.assertEqual(child.returncode, 0, stderr.decode(errors="replace"))
        self.assertTrue(acquired.exists())

    def test_invalid_guardian_generation_never_recovers_without_ownership(self):
        path = self.directory / "lease.bin"
        settings = proxy_guardian.FileRecoverySettings(path, lease_token="d" * 32)
        lease = proxy_settings.SystemProxyLease(settings)
        lease.acquire()
        applied = dict(self.registry.values)
        encoded = path.read_bytes()
        api = kernel_api()
        parent = api.OpenProcess(0x00101000, False, os.getpid())
        cancel = api.CreateEventW(None, True, True, None)
        ready = api.CreateEventW(None, True, False, None)
        for handle in (parent, cancel, ready):
            self.addCleanup(api.CloseHandle, handle)
        for token in (None, "invalid-token", "D" * 32):
            with self.subTest(token=token):
                self.assertEqual(proxy_guardian.run_proxy_guardian(parent, cancel, ready, path, token), 2)
                self.assertEqual(self.registry.values, applied)
                self.assertEqual(path.read_bytes(), encoded)
        self.assertTrue(lease.release()[0])

    def test_guarded_acquire_refuses_a_dead_watchdog(self):
        path = self.directory / "lease.bin"
        original = dict(self.registry.values)
        guardian = proxy_guardian.start_proxy_guardian(FakeSettings(), record_path=path)
        guardian.process.kill()
        guardian.process.wait(timeout=5)
        lease = proxy_settings.SystemProxyLease(guardian.settings)
        try:
            with self.assertRaisesRegex(OSError, "guardian"):
                lease.acquire()
            self.assertEqual(self.registry.values, original)
            self.assertFalse(path.exists())
        finally:
            lease.release()
            guardian.cancel()

    def test_guardian_validates_the_parent_process_identity_before_arming(self):
        self.assertIn("parent_pid", __import__("inspect").signature(proxy_guardian.run_proxy_guardian).parameters)
        path = self.directory / "lease.bin"
        settings = proxy_guardian.FileRecoverySettings(path, lease_token="e" * 32)
        lease = proxy_settings.SystemProxyLease(settings)
        lease.acquire()
        applied = dict(self.registry.values)
        api = kernel_api()
        real_parent = api.OpenProcess(0x00101000, False, os.getpid())
        not_a_process = api.CreateEventW(None, True, True, None)
        cancel = api.CreateEventW(None, True, True, None)
        ready = api.CreateEventW(None, True, False, None)
        for handle in (real_parent, not_a_process, cancel, ready):
            self.addCleanup(api.CloseHandle, handle)
        for handle, pid in ((not_a_process, os.getpid()), (real_parent, os.getpid() + 1)):
            with self.subTest(handle=handle):
                code = proxy_guardian.run_proxy_guardian(handle, cancel, ready, path, "e" * 32, parent_pid=pid)
                self.assertEqual(code, 2)
                self.assertEqual(api.WaitForSingleObject(ready, 0), 258)
                self.assertEqual(self.registry.values, applied)
                self.assertTrue(path.exists())
        self.assertTrue(lease.release()[0])

    def test_failed_child_can_settle_after_verified_proxy_release(self):
        path = self.directory / "lease.bin"
        settings = proxy_guardian.FileRecoverySettings(path, lease_token="f" * 32)
        original = dict(self.registry.values)
        process = __import__("types").SimpleNamespace(returncode=None)
        process.poll = lambda: process.returncode
        cancel = kernel_api().CreateEventW(None, True, False, None)
        guardian = proxy_guardian.ProxyGuardian(process, cancel, settings, "f" * 32)
        lease = proxy_settings.SystemProxyLease(settings)
        self.assertEqual(lease.acquire(), "managed")
        process.returncode = 2

        failed, failure = guardian.cancel()
        self.assertFalse(failed)
        self.assertIn("failed", failure)
        self.assertTrue(path.exists())
        restored, message = lease.release()
        self.assertTrue(restored, message)
        self.assertEqual(self.registry.values, original)
        self.assertFalse(path.exists())

        safe, warning = guardian.cancel()

        self.assertTrue(safe, warning)
        self.assertIn("failed", warning)
        self.assertIn("verified", warning)
        self.assertEqual(guardian.cancel(), (safe, warning))
        with self.assertRaisesRegex(OSError, "guardian"):
            lease.acquire()

    def test_first_cancel_after_verified_release_warns_about_failed_child(self):
        path = self.directory / "lease.bin"
        settings = proxy_guardian.FileRecoverySettings(path, lease_token="f" * 32)
        process = __import__("types").SimpleNamespace(returncode=None)
        process.poll = lambda: process.returncode
        cancel = kernel_api().CreateEventW(None, True, False, None)
        guardian = proxy_guardian.ProxyGuardian(process, cancel, settings, "f" * 32)
        lease = proxy_settings.SystemProxyLease(settings)
        lease.acquire()
        process.returncode = 2
        self.assertTrue(lease.release()[0])

        safe, warning = guardian.cancel()

        self.assertTrue(safe, warning)
        self.assertIn("failed", warning)
        self.assertIn("verified", warning)
        self.assertIsNone(guardian._cancel_handle)
        self.assertFalse(guardian._cancel_result[0], "Historical failure was overwritten")
        self.assertEqual(guardian.cancel(), (safe, warning))
        settings.setValue(proxy_settings.LEASE_KEY, "corrupt-record")
        settings.sync()
        self.assertFalse(guardian.cancel()[0], "Safe cancellation was cached over a later pending record")
        self.assertEqual(path.read_text(), "corrupt-record")

    def test_failed_child_cancellation_remains_a_failure_when_repeated(self):
        registry_path = self.directory / "registry.json"
        registry_path.write_text(json.dumps(self.registry.values))
        path = self.directory / "lease.bin"
        with patch.object(proxy_guardian, "_guardian_command", side_effect=isolated_command(registry_path)):
            guardian = proxy_guardian.start_proxy_guardian(FakeSettings(), record_path=path)
        guardian.settings.setValue(proxy_settings.LEASE_KEY, "corrupt-record")
        guardian.settings.sync()
        self.assertTrue(kernel_api().SetEvent(guardian._cancel_handle))
        self.assertEqual(guardian.process.wait(timeout=5), 2)

        first = guardian.cancel()

        self.assertFalse(first[0])
        self.assertIn("failed", first[1])
        self.assertIsNone(guardian._cancel_handle)
        self.assertEqual(guardian.cancel(), first)
        self.assertEqual(path.read_text(), "corrupt-record")
        self.assertEqual(FileWinreg(registry_path)._read(), self.registry.values)

    def test_cancelling_guardian_cannot_be_reused_for_a_new_lease(self):
        registry_path = self.directory / "registry.json"
        registry_path.write_text(json.dumps(self.registry.values))
        with patch.object(proxy_guardian, "_guardian_command", side_effect=isolated_command(registry_path)):
            guardian = proxy_guardian.start_proxy_guardian(FakeSettings(), record_path=self.directory / "lease.bin")
        lease = proxy_settings.SystemProxyLease(guardian.settings)
        api = proxy_guardian._kernel_api()
        try:
            with patch.object(api, "SetEvent", return_value=True), patch.object(
                proxy_guardian, "_kernel_api", return_value=api
            ), patch.object(guardian.process, "wait", side_effect=subprocess.TimeoutExpired("guardian", 0)):
                self.assertFalse(guardian.cancel(timeout=0)[0])
            self.assertIsNone(guardian.process.poll())
            with self.assertRaisesRegex(OSError, "guardian"):
                lease.acquire()
            self.assertFalse(guardian.settings.path.exists())
        finally:
            lease.release()
            guardian.cancel()

    def test_file_recovery_is_encrypted_and_deserializable(self):
        self.assertIsNotNone(proxy_guardian, "A headless crash guardian module is required")
        self.assertTrue(hasattr(proxy_guardian, "FileRecoverySettings"))
        path = self.directory / "lease.bin"
        settings = proxy_guardian.FileRecoverySettings(path, lease_token="a" * 32)
        original = dict(self.registry.values)
        lease = proxy_settings.SystemProxyLease(settings)
        self.assertEqual(lease.acquire(), "managed")
        self.assertNotIn(b"intranet", path.read_bytes())
        self.assertNotIn(b"127.0.0.1", path.read_bytes())

        reopened = proxy_guardian.FileRecoverySettings(path)
        restored, _message = proxy_settings.recover_pending_system_proxy(reopened, expected_token="a" * 32)

        self.assertTrue(restored)
        self.assertEqual(self.registry.values, original)
        self.assertEqual(reopened.value(proxy_settings.LEASE_KEY, "", type=str), "")


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "--isolated-lock":
        path, ready, acquired = map(Path, sys.argv[2:5])
        ready.write_text("ready")
        with proxy_guardian.FileRecoverySettings(path).locked():
            acquired.write_text("acquired")
        raise SystemExit(0)
    if len(sys.argv) > 1 and sys.argv[1] == "--isolated-guardian":
        registry_path = Path(sys.argv[2])
        sys.modules["winreg"] = FileWinreg(registry_path)
        proxy_settings._notify_windows = lambda: True
        code = proxy_guardian.guardian_main(sys.argv[3:])
        (registry_path.parent / "guardian-result.txt").write_text(str(code))
        raise SystemExit(code)
    if len(sys.argv) > 1 and sys.argv[1] == "--isolated-parent":
        isolated_parent(sys.argv[2])
        raise SystemExit(0)
    unittest.main()
