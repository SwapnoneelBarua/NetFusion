from __future__ import annotations

import base64
import copy
import json
import sys
import types
import unittest
from contextlib import contextmanager
from unittest.mock import Mock, patch

sys.path.insert(0, str(__import__("pathlib").Path(__file__).resolve().parents[1] / "src"))

import proxy_settings  # noqa: E402
REAL_NOTIFY_WINDOWS = proxy_settings._notify_windows


class FakeKey:
    def __init__(self, values):
        self.values = values

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False


class FakeWinreg(types.ModuleType):
    HKEY_CURRENT_USER = object()
    KEY_QUERY_VALUE = 1
    KEY_SET_VALUE = 2
    REG_SZ = 1
    REG_DWORD = 4

    def __init__(self, values=None):
        super().__init__("winreg")
        self.values = dict(values or {})

    def OpenKey(self, _root, _path, _reserved, _access):
        return FakeKey(self.values)

    def QueryValueEx(self, key, name):
        if name not in key.values:
            raise FileNotFoundError(name)
        return key.values[name]

    def SetValueEx(self, key, name, _reserved, value_type, value):
        key.values[name] = (value, value_type)

    def DeleteValue(self, key, name):
        if name not in key.values:
            raise FileNotFoundError(name)
        del key.values[name]


class FakeSettings:
    class Status:
        NoError = 0

    def __init__(self):
        self.values = {}

    def setValue(self, name, value):
        self.values[name] = value

    def value(self, name, default="", type=None):
        return self.values.get(name, default)

    def remove(self, name):
        self.values.pop(name, None)

    def sync(self):
        pass

    def status(self):
        return self.Status.NoError


@unittest.skipUnless(sys.platform == "win32", "Windows registry/DPAPI behavior is Windows-only")
class ProxyLeaseTests(unittest.TestCase):
    def setUp(self):
        self.registry = FakeWinreg({"ProxyOverride": ("intranet", FakeWinreg.REG_SZ)})
        self.settings = FakeSettings()
        self.patches = [
            patch.dict(sys.modules, {"winreg": self.registry}),
            patch.object(proxy_settings, "_notify_windows"),
        ]
        for patcher in self.patches:
            patcher.start()

    def tearDown(self):
        for patcher in reversed(self.patches):
            patcher.stop()

    def test_managed_proxy_is_restored_on_release(self):
        original = dict(self.registry.values)
        lease = proxy_settings.SystemProxyLease(self.settings)
        self.assertEqual(lease.acquire(), "managed")
        self.assertEqual(self.registry.values["ProxyServer"], ("127.0.0.1:10801", FakeWinreg.REG_SZ))

        restored, _message = lease.release()

        self.assertTrue(restored)
        self.assertEqual(self.registry.values, original)

    def test_recovery_restores_only_values_still_owned_by_netfusion(self):
        lease = proxy_settings.SystemProxyLease(self.settings)
        lease.acquire()
        self.registry.values["ProxyServer"] = ("another-app:8080", FakeWinreg.REG_SZ)

        restored, message = proxy_settings.recover_pending_system_proxy(self.settings)

        self.assertTrue(restored)
        self.assertEqual(self.registry.values["ProxyServer"], ("another-app:8080", FakeWinreg.REG_SZ))
        self.assertIn("left alone", message)
        self.assertNotIn(proxy_settings.LEASE_KEY, self.settings.values)

    def test_failed_write_after_mutation_is_rolled_back(self):
        original = dict(self.registry.values)
        write = self.registry.SetValueEx
        failed = False

        def fail_after_write(key, name, reserved, value_type, value):
            nonlocal failed
            write(key, name, reserved, value_type, value)
            if not failed:
                failed = True
                raise OSError("injected partial write")

        lease = proxy_settings.SystemProxyLease(self.settings)
        with patch.object(self.registry, "SetValueEx", side_effect=fail_after_write):
            with self.assertRaises(OSError):
                lease.acquire()

        self.assertEqual(self.registry.values, original)
        self.assertNotIn(proxy_settings.LEASE_KEY, self.settings.values)

    def test_failed_rollback_keeps_encrypted_recovery_record(self):
        write = self.registry.SetValueEx

        def fail_after_write(key, name, reserved, value_type, value):
            write(key, name, reserved, value_type, value)
            raise OSError("injected write failure")

        lease = proxy_settings.SystemProxyLease(self.settings)
        with patch.object(self.registry, "SetValueEx", side_effect=fail_after_write), patch.object(
            self.registry, "DeleteValue", side_effect=OSError("injected rollback failure")
        ):
            with self.assertRaisesRegex(OSError, "recovery record.*kept"):
                lease.acquire()

        encoded = self.settings.values[proxy_settings.LEASE_KEY]
        self.assertIsInstance(encoded, str)
        self.assertNotIn("intranet", encoded)
        self.assertEqual(self.registry.values["ProxyEnable"], (1, FakeWinreg.REG_DWORD))
        self.assertTrue(lease.release()[0])
        self.assertNotIn(proxy_settings.LEASE_KEY, self.settings.values)

    def test_release_readback_mismatch_keeps_recovery_record(self):
        lease = proxy_settings.SystemProxyLease(self.settings)
        lease.acquire()
        encoded = self.settings.values[proxy_settings.LEASE_KEY]
        delete = self.registry.DeleteValue

        def ignore_enable_delete(key, name):
            if name != "ProxyEnable":
                delete(key, name)

        with patch.object(self.registry, "DeleteValue", side_effect=ignore_enable_delete):
            restored, message = lease.release()

        self.assertFalse(restored)
        self.assertIn("verify", message)
        self.assertEqual(self.settings.values[proxy_settings.LEASE_KEY], encoded)
        self.assertTrue(lease.release()[0])

    def test_release_sync_failure_keeps_recovery_record(self):
        lease = proxy_settings.SystemProxyLease(self.settings)
        lease.acquire()
        encoded = self.settings.values[proxy_settings.LEASE_KEY]

        with patch.object(self.settings, "status", side_effect=lambda: 0 if proxy_settings.LEASE_KEY in self.settings.values else 1):
            restored, message = lease.release()

        self.assertFalse(restored)
        self.assertIn("recovery record", message)
        self.assertEqual(self.settings.values[proxy_settings.LEASE_KEY], encoded)
        self.assertTrue(lease.release()[0])

    def test_acquire_sync_failure_keeps_record_without_registry_writes(self):
        original = dict(self.registry.values)
        with patch.object(self.settings, "status", side_effect=lambda: 1 if proxy_settings.LEASE_KEY in self.settings.values else 0):
            with self.assertRaisesRegex(OSError, "recovery record"):
                proxy_settings.SystemProxyLease(self.settings).acquire()

        self.assertEqual(self.registry.values, original)
        self.assertIn(proxy_settings.LEASE_KEY, self.settings.values)

    def test_acquire_readback_mismatch_rolls_back(self):
        original = dict(self.registry.values)
        write = self.registry.SetValueEx

        def ignore_server_write(key, name, reserved, value_type, value):
            if name != "ProxyServer":
                write(key, name, reserved, value_type, value)

        with patch.object(self.registry, "SetValueEx", side_effect=ignore_server_write):
            with self.assertRaisesRegex(OSError, "verify"):
                proxy_settings.SystemProxyLease(self.settings).acquire()

        self.assertEqual(self.registry.values, original)
        self.assertNotIn(proxy_settings.LEASE_KEY, self.settings.values)

    def test_repeated_acquire_reuses_same_live_lease(self):
        lease = proxy_settings.SystemProxyLease(self.settings)
        self.assertEqual(lease.acquire(), "managed")
        encoded = self.settings.values[proxy_settings.LEASE_KEY]
        applied = dict(self.registry.values)

        self.assertEqual(lease.acquire(), "managed")

        self.assertEqual(self.settings.values[proxy_settings.LEASE_KEY], encoded)
        self.assertEqual(self.registry.values, applied)
        self.assertTrue(lease.release()[0])
        self.assertEqual(lease.release(), (False, ""))

    def test_stale_release_does_not_restore_a_later_session(self):
        first = proxy_settings.SystemProxyLease(self.settings)
        first.acquire()
        first.release()
        later = proxy_settings.SystemProxyLease(self.settings)
        later.acquire()
        applied = dict(self.registry.values)
        encoded = self.settings.values[proxy_settings.LEASE_KEY]

        restored, message = first.release()

        self.assertFalse(restored)
        self.assertIn("another session", message)
        self.assertEqual(self.registry.values, applied)
        self.assertEqual(self.settings.values[proxy_settings.LEASE_KEY], encoded)
        self.assertTrue(later.release()[0])

    def test_acquire_never_overwrites_a_pending_recovery_record(self):
        self.settings.values[proxy_settings.LEASE_KEY] = "corrupt-record"
        original = dict(self.registry.values)

        with self.assertRaisesRegex(OSError, "pending"):
            proxy_settings.SystemProxyLease(self.settings).acquire()

        self.assertEqual(self.settings.values[proxy_settings.LEASE_KEY], "corrupt-record")
        self.assertEqual(self.registry.values, original)

    def test_invalid_decrypted_records_never_change_registry(self):
        lease = proxy_settings.SystemProxyLease(self.settings)
        lease.acquire()
        applied = dict(self.registry.values)
        encoded = self.settings.values[proxy_settings.LEASE_KEY]
        payload = json.loads(proxy_settings._dpapi(base64.b64decode(encoded), False))
        invalid_records = []
        for section in ("previous", "applied"):
            invalid = copy.deepcopy(payload)
            invalid[section].pop("ProxyServer")
            invalid_records.append(invalid)
            invalid = copy.deepcopy(payload)
            invalid[section]["UnexpectedName"] = ["value", 1]
            invalid_records.append(invalid)
        invalid = copy.deepcopy(payload)
        invalid["previous"]["ProxyServer"] = ["secret@example", "not-a-registry-type"]
        invalid_records.append(invalid)
        invalid = copy.deepcopy(payload)
        invalid["token"] = "invalid-token"
        invalid_records.append(invalid)
        invalid = copy.deepcopy(payload)
        invalid["version"] = 999
        invalid_records.append(invalid)

        for invalid in invalid_records:
            with self.subTest(invalid=invalid):
                proxy_settings._save_encrypted(self.settings, invalid)
                invalid_encoded = self.settings.values[proxy_settings.LEASE_KEY]
                restored, message = proxy_settings.recover_pending_system_proxy(self.settings)
                self.assertFalse(restored)
                self.assertIn("invalid", message.lower())
                self.assertNotIn("secret@example", message)
                self.assertEqual(self.registry.values, applied)
                self.assertEqual(self.settings.values[proxy_settings.LEASE_KEY], invalid_encoded)

        self.settings.values[proxy_settings.LEASE_KEY] = encoded
        self.assertTrue(lease.release()[0])

    def test_custom_loopback_proxy_address_is_restorable(self):
        self.assertIn("proxy_address", __import__("inspect").signature(proxy_settings.SystemProxyLease).parameters)
        for address, expected in ((('127.0.0.1', 18081), '127.0.0.1:18081'), (('::1', 18082), '[::1]:18082')):
            with self.subTest(address=address):
                original = dict(self.registry.values)
                lease = proxy_settings.SystemProxyLease(self.settings, proxy_address=address)
                self.assertEqual(lease.acquire(), "managed")
                self.assertEqual(self.registry.values["ProxyServer"], (expected, FakeWinreg.REG_SZ))
                self.assertTrue(lease.release()[0])
                self.assertEqual(self.registry.values, original)

    def test_proxy_address_rejects_nonloopback_or_invalid_ports(self):
        original = dict(self.registry.values)
        for address in (("192.0.2.1", 10801), ("127.0.0.1", 0), ("127.0.0.1", 65536),
                        ("127.0.0.1", True), ("user:password@127.0.0.1", 10801), ("127.0.0.1;remote", 10801)):
            with self.subTest(address=address):
                with self.assertRaises(ValueError):
                    proxy_settings.SystemProxyLease(self.settings, proxy_address=address)
        self.assertEqual(self.registry.values, original)
        self.assertEqual(self.settings.values, {})

    def test_repeated_acquire_does_not_claim_changed_proxy_ownership(self):
        lease = proxy_settings.SystemProxyLease(self.settings)
        lease.acquire()
        self.registry.values["ProxyServer"] = ("later-app:8080", FakeWinreg.REG_SZ)
        changed = dict(self.registry.values)
        encoded = self.settings.values[proxy_settings.LEASE_KEY]

        with self.assertRaisesRegex(OSError, "ownership"):
            lease.acquire()

        self.assertEqual(self.registry.values, changed)
        self.assertEqual(self.settings.values[proxy_settings.LEASE_KEY], encoded)
        self.assertTrue(lease.release()[0])
        self.assertEqual(self.registry.values["ProxyServer"], ("later-app:8080", FakeWinreg.REG_SZ))

    def test_lease_operations_hold_the_recovery_store_lock(self):
        observations = []

        class LockedSettings(FakeSettings):
            depth = 0

            @contextmanager
            def locked(self):
                self.depth += 1
                try:
                    yield
                finally:
                    self.depth -= 1

            def value(self, *args, **kwargs):
                observations.append(self.depth)
                return super().value(*args, **kwargs)

            def setValue(self, *args):
                observations.append(self.depth)
                return super().setValue(*args)

            def remove(self, *args):
                observations.append(self.depth)
                return super().remove(*args)

        settings = LockedSettings()
        lease = proxy_settings.SystemProxyLease(settings)
        lease.acquire()
        lease.release()

        self.assertTrue(observations)
        self.assertTrue(all(depth > 0 for depth in observations), observations)
        self.assertEqual(settings.depth, 0)

    def test_failed_windows_refresh_is_reported_without_discarding_recovery(self):
        lease = proxy_settings.SystemProxyLease(self.settings)
        original = dict(self.registry.values)
        lease.acquire()
        encoded = self.settings.values[proxy_settings.LEASE_KEY]

        with patch.object(proxy_settings, "_notify_windows", return_value=False):
            restored, message = lease.release()

        self.assertFalse(restored)
        self.assertIn("refresh", message.lower())
        self.assertEqual(self.registry.values, original)
        self.assertEqual(self.settings.values[proxy_settings.LEASE_KEY], encoded)
        self.assertTrue(lease.release()[0])

    def test_windows_refresh_checks_both_native_return_values(self):
        for results, expected in (((1, 1), True), ((0, 1), False), ((1, 0), False), ((0, 0), False)):
            with self.subTest(results=results):
                notify = Mock(side_effect=results)
                library = types.SimpleNamespace(InternetSetOptionW=notify)
                with patch.object(proxy_settings.ctypes, "WinDLL", return_value=library):
                    self.assertIs(REAL_NOTIFY_WINDOWS(), expected)
                self.assertEqual([call.args[1] for call in notify.call_args_list], [39, 37])

    def test_acquire_requires_encrypted_record_readback_before_registry_writes(self):
        original = dict(self.registry.values)
        with patch.object(self.settings, "setValue", return_value=None):
            with self.assertRaisesRegex(OSError, "recovery record"):
                proxy_settings.SystemProxyLease(self.settings).acquire()
        self.assertEqual(self.registry.values, original)
        self.assertEqual(self.settings.values, {})

    def test_release_requires_recovery_record_removal_readback(self):
        lease = proxy_settings.SystemProxyLease(self.settings)
        lease.acquire()
        encoded = self.settings.values[proxy_settings.LEASE_KEY]
        with patch.object(self.settings, "remove", return_value=None):
            restored, message = lease.release()
        self.assertFalse(restored)
        self.assertIn("recovery record", message)
        self.assertEqual(self.settings.values[proxy_settings.LEASE_KEY], encoded)
        self.assertTrue(lease.release()[0])

    def test_recovery_does_not_disable_a_later_active_proxy(self):
        lease = proxy_settings.SystemProxyLease(self.settings)
        lease.acquire()
        self.registry.values["ProxyServer"] = ("later-app:8080", FakeWinreg.REG_SZ)
        restored, message = lease.release()
        self.assertTrue(restored, message)
        self.assertEqual(self.registry.values["ProxyServer"], ("later-app:8080", FakeWinreg.REG_SZ))
        self.assertEqual(self.registry.values.get("ProxyEnable"), (1, FakeWinreg.REG_DWORD))
        self.assertIn("left alone", message)

    def test_recovery_preserves_server_changed_during_enable_recheck(self):
        lease = proxy_settings.SystemProxyLease(self.settings)
        lease.acquire()
        read = self.registry.QueryValueEx
        enable_reads = 0
        concurrent_server = ("concurrent-app:8080", FakeWinreg.REG_SZ)

        def change_on_second_enable_read(key, name):
            nonlocal enable_reads
            entry = read(key, name)
            if name == "ProxyEnable":
                enable_reads += 1
                if enable_reads == 2:
                    self.registry.values["ProxyServer"] = concurrent_server
            return entry

        with patch.object(self.registry, "QueryValueEx", side_effect=change_on_second_enable_read):
            restored, message = lease.release()

        self.assertTrue(restored, message)
        self.assertEqual(self.registry.values.get("ProxyServer"), concurrent_server)
        self.assertEqual(self.registry.values.get("ProxyEnable"), (1, FakeWinreg.REG_DWORD))
        self.assertIn("left alone", message)
        self.assertNotIn(proxy_settings.LEASE_KEY, self.settings.values)

    def test_recovery_verifies_preserved_proxy_pair_before_clearing_journal(self):
        lease = proxy_settings.SystemProxyLease(self.settings)
        lease.acquire()
        encoded = self.settings.values[proxy_settings.LEASE_KEY]
        concurrent_server = ("concurrent-app:8080", FakeWinreg.REG_SZ)
        self.registry.values["ProxyServer"] = concurrent_server
        write = self.registry.SetValueEx

        def change_enable_during_override_restore(key, name, reserved, value_type, value):
            write(key, name, reserved, value_type, value)
            if name == "ProxyOverride":
                self.registry.values["ProxyEnable"] = (0, FakeWinreg.REG_DWORD)

        with patch.object(self.registry, "SetValueEx", side_effect=change_enable_during_override_restore):
            restored, message = lease.release()

        self.assertFalse(restored, "A changed preserved enable/server pair was reported as verified")
        self.assertIn("verify", message)
        self.assertEqual(self.registry.values["ProxyServer"], concurrent_server)
        self.assertEqual(self.registry.values["ProxyEnable"], (0, FakeWinreg.REG_DWORD))
        self.assertEqual(self.settings.values[proxy_settings.LEASE_KEY], encoded)
        self.assertTrue(lease.release()[0])

    def test_recovery_keeps_journal_when_preserved_server_readback_is_denied(self):
        lease = proxy_settings.SystemProxyLease(self.settings)
        lease.acquire()
        encoded = self.settings.values[proxy_settings.LEASE_KEY]
        self.registry.values["ProxyServer"] = ("concurrent-app:8080", FakeWinreg.REG_SZ)
        read = self.registry.QueryValueEx
        server_reads = 0

        def deny_final_server_read(key, name):
            nonlocal server_reads
            if name == "ProxyServer":
                server_reads += 1
                if server_reads == 3:
                    raise PermissionError("preserved server readback denied")
            return read(key, name)

        with patch.object(self.registry, "QueryValueEx", side_effect=deny_final_server_read):
            restored, message = lease.release()

        self.assertFalse(restored)
        self.assertIn("verify", message)
        self.assertEqual(self.settings.values[proxy_settings.LEASE_KEY], encoded)
        self.assertEqual(self.registry.values["ProxyServer"], ("concurrent-app:8080", FakeWinreg.REG_SZ))
        self.assertEqual(self.registry.values["ProxyEnable"], (1, FakeWinreg.REG_DWORD))
        self.assertTrue(lease.release()[0])

    def test_recovery_rechecks_ownership_immediately_before_each_write(self):
        lease = proxy_settings.SystemProxyLease(self.settings)
        lease.acquire()
        read = self.registry.QueryValueEx
        changed = False

        def change_after_snapshot(key, name):
            nonlocal changed
            entry = read(key, name)
            if name == "ProxyOverride" and not changed:
                changed = True
                self.registry.values["ProxyServer"] = ("concurrent-app:8080", FakeWinreg.REG_SZ)
            return entry

        with patch.object(self.registry, "QueryValueEx", side_effect=change_after_snapshot):
            restored, message = lease.release()

        self.assertTrue(restored, message)
        self.assertEqual(self.registry.values.get("ProxyServer"), ("concurrent-app:8080", FakeWinreg.REG_SZ))
        self.assertEqual(self.registry.values.get("ProxyEnable"), (1, FakeWinreg.REG_DWORD))
        self.assertIn("left alone", message)

    def test_acquire_preserves_a_proxy_changed_while_recovery_was_saved(self):
        concurrent = {"ProxyEnable": (1, FakeWinreg.REG_DWORD),
                      "ProxyServer": ("concurrent-app:8080", FakeWinreg.REG_SZ),
                      "ProxyOverride": ("intranet", FakeWinreg.REG_SZ)}
        changed = False

        def change_during_save():
            nonlocal changed
            if not changed and proxy_settings.LEASE_KEY in self.settings.values:
                changed = True
                self.registry.values.update(concurrent)

        with patch.object(self.settings, "sync", side_effect=change_during_save):
            result = proxy_settings.SystemProxyLease(self.settings).acquire()

        self.assertEqual(result, "manual")
        self.assertEqual(self.registry.values, concurrent)
        self.assertNotIn(proxy_settings.LEASE_KEY, self.settings.values)

    def test_acquire_refresh_failure_rolls_back_before_reporting_failure(self):
        original = dict(self.registry.values)
        lease = proxy_settings.SystemProxyLease(self.settings)
        with patch.object(proxy_settings, "_notify_windows", side_effect=[False, True]):
            with self.assertRaisesRegex(OSError, "refresh"):
                lease.acquire()
        self.assertEqual(self.registry.values, original)
        self.assertNotIn(proxy_settings.LEASE_KEY, self.settings.values)

    def test_acquire_preserves_auto_configuration_activated_during_save(self):
        for name, entry in (("AutoConfigURL", ("https://later-app.example/pac", FakeWinreg.REG_SZ)),
                            ("AutoDetect", (1, FakeWinreg.REG_DWORD))):
            with self.subTest(name=name):
                original = {"ProxyOverride": ("intranet", FakeWinreg.REG_SZ), name: entry}
                self.registry.values = {"ProxyOverride": ("intranet", FakeWinreg.REG_SZ)}
                settings = FakeSettings()
                def change_during_save():
                    if proxy_settings.LEASE_KEY in settings.values:
                        self.registry.values.update({name: entry})

                with patch.object(settings, "sync", side_effect=change_during_save):
                    result = proxy_settings.SystemProxyLease(settings).acquire()
                self.assertEqual(result, "manual")
                self.assertEqual(self.registry.values, original)
                self.assertNotIn(proxy_settings.LEASE_KEY, settings.values)

    def test_acquire_rejects_state_that_cannot_be_safely_recovered(self):
        invalid_states = [("override", (123, FakeWinreg.REG_DWORD)),
                          ("override", ("bad\x00override", FakeWinreg.REG_SZ)),
                          ("token", "invalid-token")]
        for kind, value in invalid_states:
            with self.subTest(kind=kind):
                self.registry.values = {"ProxyOverride": ("intranet", FakeWinreg.REG_SZ)}
                settings = FakeSettings()
                if kind == "override":
                    self.registry.values["ProxyOverride"] = value
                else:
                    settings.lease_token = value
                original = dict(self.registry.values)
                with self.assertRaisesRegex(OSError, "recovery record"):
                    proxy_settings.SystemProxyLease(settings).acquire()
                self.assertEqual(self.registry.values, original)
                self.assertEqual(settings.values, {})

    def test_recovery_synchronizes_settings_before_reading_the_record(self):
        original = dict(self.registry.values)
        proxy_settings.SystemProxyLease(self.settings).acquire()
        encoded = self.settings.values[proxy_settings.LEASE_KEY]
        reopened = FakeSettings()
        loaded = False

        def load_once():
            nonlocal loaded
            if not loaded:
                loaded = True
                reopened.values[proxy_settings.LEASE_KEY] = encoded

        with patch.object(reopened, "sync", side_effect=load_once):
            restored, message = proxy_settings.recover_pending_system_proxy(reopened)

        self.assertTrue(restored, message)
        self.assertEqual(self.registry.values, original)
        self.assertNotIn(proxy_settings.LEASE_KEY, reopened.values)

    def test_acquire_synchronizes_before_looking_for_a_pending_record(self):
        original = dict(self.registry.values)
        settings = FakeSettings()

        def load_pending():
            settings.values[proxy_settings.LEASE_KEY] = "pending-corrupt-record"

        with patch.object(settings, "sync", side_effect=load_pending):
            with self.assertRaisesRegex(OSError, "pending"):
                proxy_settings.SystemProxyLease(settings).acquire()
        self.assertEqual(settings.values[proxy_settings.LEASE_KEY], "pending-corrupt-record")
        self.assertEqual(self.registry.values, original)

    def test_acquire_failure_message_does_not_expose_proxy_credentials(self):
        original = dict(self.registry.values)
        with patch.object(self.registry, "SetValueEx", side_effect=OSError("secret-user:secret-password@proxy")):
            with self.assertRaises(OSError) as caught:
                proxy_settings.SystemProxyLease(self.settings).acquire()
        self.assertNotIn("secret-user", str(caught.exception))
        self.assertNotIn("secret-password", str(caught.exception))
        self.assertIn("verified", str(caught.exception))
        self.assertEqual(self.registry.values, original)
        self.assertNotIn(proxy_settings.LEASE_KEY, self.settings.values)

    def test_existing_manual_proxy_is_preserved(self):
        self.registry.values.update({
            "ProxyEnable": (1, FakeWinreg.REG_DWORD),
            "ProxyServer": ("existing-proxy:8080", FakeWinreg.REG_SZ),
        })
        original = dict(self.registry.values)

        result = proxy_settings.SystemProxyLease(self.settings).acquire()

        self.assertEqual(result, "manual")
        self.assertEqual(self.registry.values, original)
        self.assertNotIn(proxy_settings.LEASE_KEY, self.settings.values)

    def test_pac_configuration_is_preserved(self):
        self.registry.values["AutoConfigURL"] = ("https://proxy.example/pac", FakeWinreg.REG_SZ)
        original = dict(self.registry.values)

        result = proxy_settings.SystemProxyLease(self.settings).acquire()

        self.assertEqual(result, "manual")
        self.assertEqual(self.registry.values, original)


if __name__ == "__main__":
    unittest.main()
