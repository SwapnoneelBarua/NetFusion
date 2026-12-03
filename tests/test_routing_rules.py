from __future__ import annotations

import importlib.util
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))


class BypassRulesTests(unittest.TestCase):
    def test_executable_bypass_is_windows_case_insensitive(self):
        import inspect
        from routing_rules import BypassRules
        self.assertIn("processes", inspect.signature(BypassRules).parameters, "Executable bypass is missing")
        rules = BypassRules(subnets=[], processes=["game.exe", "voice.exe"])
        self.assertTrue(rules.should_bypass("8.8.8.8", process=r"C:\Games\GAME.EXE"))
        self.assertTrue(rules.should_bypass("8.8.8.8", process="voice.exe"))
        self.assertFalse(rules.should_bypass("8.8.8.8", process="browser.exe"))
        self.assertFalse(rules.should_bypass("8.8.8.8", process=None))

    def test_invalid_executable_rules_are_rejected_without_repair(self):
        from routing_rules import BypassRules
        for name in ("", "*.exe", "not-an-executable.txt", " game.exe", "folder/game.exe"):
            with self.subTest(name=name):
                with self.assertRaisesRegex(ValueError, "executable"):
                    BypassRules(processes=[name])

    @unittest.skipUnless(sys.platform == "win32", "Windows process ownership qualification")
    def test_real_loopback_connection_identifies_owning_executable(self):
        import ntpath
        import socket
        import routing_rules
        self.assertTrue(hasattr(routing_rules, "ProcessResolver"), "Proxy client process discovery is missing")
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen(1)
            with socket.create_connection(listener.getsockname(), timeout=3) as client:
                accepted, _ = listener.accept()
                with accepted:
                    process = routing_rules.ProcessResolver().process_for_connection(client.getsockname(), listener.getsockname())
                    self.assertIsNotNone(process)
                    self.assertEqual(ntpath.basename(process).casefold(), ntpath.basename(sys.executable).casefold())

    def test_cidr_bypass_matches_ipv4_ipv6_and_resolved_local_hosts(self):
        self.assertIsNotNone(importlib.util.find_spec("routing_rules"), "Split-tunnel rules are missing")
        from routing_rules import BypassRules
        rules = BypassRules(subnets=["127.0.0.0/8", "192.168.0.0/16", "10.0.0.0/8", "::1/128"])
        self.assertTrue(rules.should_bypass("127.0.0.1"))
        self.assertTrue(rules.should_bypass("192.168.1.5"))
        self.assertTrue(rules.should_bypass("::1"))
        self.assertTrue(rules.should_bypass("internal.example", resolved_addresses=["10.1.2.3"]))
        self.assertFalse(rules.should_bypass("8.8.8.8"))
        self.assertFalse(rules.should_bypass("2606:4700:4700::1111"))


class EngineRoutingTests(unittest.TestCase):
    @unittest.skipUnless(sys.platform == "win32", "Windows proxy process ownership")
    def test_proxy_process_bypass_selects_primary_for_new_connections(self):
        import ntpath
        import socket
        from proxy_engine import AdapterPath, LocalProxyEngine
        from routing_rules import BypassRules
        primary = AdapterPath("Primary", 6, "192.168.1.5", "192.168.1.1")
        other = AdapterPath("Other", 16, "10.1.2.3", "10.1.2.1")
        engine = LocalProxyEngine([primary, other], bypass_rules=BypassRules(subnets=[], processes=[ntpath.basename(sys.executable)]), primary_path=primary)
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen(2)
            for _ in range(2):
                with socket.create_connection(listener.getsockname(), timeout=3) as client:
                    accepted, _ = listener.accept()
                    with accepted:
                        self.assertEqual(engine.paths_for_destination("8.8.8.8", accepted), (primary,))


    def test_subnet_bypass_selects_primary_and_loopback_uses_local_route(self):
        import inspect
        from proxy_engine import AdapterPath, LocalProxyEngine
        from routing_rules import BypassRules
        self.assertIn("bypass_rules", inspect.signature(LocalProxyEngine).parameters, "Engine split tunneling is missing")
        primary = AdapterPath("Primary", 6, "192.168.1.5", "192.168.1.1")
        other = AdapterPath("Other", 16, "10.1.2.3", "10.1.2.1")
        engine = LocalProxyEngine([primary, other], bypass_rules=BypassRules(), primary_path=primary)
        self.assertEqual(engine.paths_for_destination("10.20.30.40", None), (primary,))
        direct = engine.paths_for_destination("127.0.0.1", None)[0]
        self.assertEqual(direct.interface_index, 0)
        self.assertEqual(direct.ipv4_address, "0.0.0.0")
        public = [engine.paths_for_destination("8.8.8.8", None)[0] for _ in range(4)]
        self.assertEqual(set(public), {primary, other})


    def test_primary_bypass_follows_source_renewal_on_captured_interface_only(self):
        from dataclasses import replace
        from proxy_engine import AdapterPath, LocalProxyEngine
        from routing_rules import BypassRules
        primary = AdapterPath("Primary", 6, "192.168.1.5")
        other = AdapterPath("Other", 16, "10.1.2.3")
        engine = LocalProxyEngine([primary, other], bypass_rules=BypassRules(), primary_path=primary)
        renewed = replace(primary, ipv4_address="192.168.1.9", ipv6_address="2001:db8::9")
        engine.update_paths([other, renewed])
        self.assertEqual(engine.paths_for_destination("10.20.30.40"), (renewed,), "Bypass retained expired source IP")
        self.assertEqual(engine.primary_path, renewed)


    def test_removed_primary_fails_bypass_instead_of_switching_nics(self):
        from dataclasses import replace
        from proxy_engine import AdapterPath, LocalProxyEngine
        from routing_rules import BypassRules
        primary = AdapterPath("Primary", 6, "192.168.1.5")
        other = AdapterPath("Other", 16, "10.1.2.3")
        engine = LocalProxyEngine([primary, other], bypass_rules=BypassRules(), primary_path=primary)
        engine.update_paths([other])
        with self.assertRaisesRegex(OSError, "[Rr]estart"):
            engine.paths_for_destination("10.20.30.40")
        self.assertEqual(engine.paths_for_destination("8.8.8.8"), (other,))
        self.assertEqual(engine.paths_for_destination("127.0.0.1")[0].interface_index, 0)
        recovered = replace(primary, ipv4_address="192.168.1.9")
        engine.update_paths([other, recovered])
        self.assertEqual(engine.paths_for_destination("10.20.30.40"), (recovered,))


    def test_reserving_planned_bypass_rechecks_primary_after_pool_churn(self):
        from dataclasses import replace
        from proxy_engine import AdapterPath, LocalProxyEngine
        from routing_rules import BypassRules
        primary = AdapterPath("Primary", 6, "192.168.1.5")
        other = AdapterPath("Other", 16, "10.1.2.3")
        engine = LocalProxyEngine([primary, other], bypass_rules=BypassRules(), primary_path=primary)
        plan = engine.resolve_destination("10.20.30.40", 443)
        renewed = replace(primary, ipv4_address="192.168.1.9")
        engine.update_paths([other, renewed])
        paths, reservation = engine.reserve_destination("10.20.30.40", plan)
        try:
            self.assertEqual(paths, (renewed,), "Resolved bypass plan retained an expired source IP")
        finally:
            engine.release_reservation(reservation)
        engine.update_paths([other])
        with self.assertRaisesRegex(OSError, "[Rr]estart"):
            engine.reserve_destination("10.20.30.40", plan)
        self.assertEqual(engine.scheduler.load_snapshot(), {})


if __name__ == "__main__":
    unittest.main()
