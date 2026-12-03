"""Read-only Windows discovery and asynchronous egress-health contracts."""

from __future__ import annotations

import importlib
import importlib.util
import inspect
import json
from pathlib import Path
from queue import Empty, Queue
import select
import subprocess
import socket
import sys
import threading
import time
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))


class DiscoveryTests(unittest.TestCase):
    def monitor_module(self):
        self.assertIsNotNone(
            importlib.util.find_spec("network_monitor"),
            "The network_monitor implementation is missing.",
        )
        return importlib.import_module("network_monitor")

    @staticmethod
    def adapter(**overrides):
        row = {
            "Name": "Wi-Fi",
            "InterfaceDescription": "Physical wireless adapter",
            "Status": "Up",
            "LinkSpeed": "866.7 Mbps",
            "ifIndex": 6,
            "HardwareInterface": True,
            "IPv4Address": "192.0.2.10",
            "IPv4Gateway": "192.0.2.1",
        }
        row.update(overrides)
        return row

    def test_ipv4_only_default_route_produces_a_bound_path(self):
        module = self.monitor_module()
        paths = module.paths_from_adapters([self.adapter()])
        self.assertEqual(len(paths), 1)
        path = paths[0]
        self.assertEqual(path.name, "Wi-Fi")
        self.assertEqual(path.interface_index, 6)
        self.assertEqual(path.ipv4_address, "192.0.2.10")
        self.assertEqual(path.gateway, "192.0.2.1")

    def test_own_netfusion_tun_is_visible_but_never_an_egress(self):
        module = self.monitor_module()
        row = self.adapter(
            Name="netfusion-tun",
            InterfaceDescription="Wintun Userspace Tunnel",
            HardwareInterface=False,
        )
        self.assertEqual(module.paths_from_adapters([row]), [])
        self.assertEqual(row["Name"], "netfusion-tun")

    def test_malformed_adapter_rows_are_skipped_without_losing_valid_rows(self):
        module = self.monitor_module()
        malformed = [
            None,
            "not an adapter",
            {},
            self.adapter(ifIndex="broken"),
            self.adapter(ifIndex=-1),
            self.adapter(ifIndex=6.5),
            self.adapter(IPv4Address="not-an-ip"),
            self.adapter(IPv4Address="127.0.0.1"),
            self.adapter(IPv4Address="169.254.2.3"),
            self.adapter(IPv4Address="224.0.0.1"),
            self.adapter(IPv4Address="0.0.0.0"),
            self.adapter(IPv4Gateway="bad-gateway"),
            self.adapter(IPv4Gateway=""),
            self.adapter(Status="Disconnected"),
        ]
        paths = module.paths_from_adapters(malformed + [self.adapter()])
        self.assertEqual(len(paths), 1)
        self.assertEqual(paths[0].interface_index, 6)
        self.assertEqual(module.paths_from_adapters(None), [])

    def test_snapshot_keeps_hidden_virtual_dual_stack_adapters(self):
        module = self.monitor_module()
        self.assertTrue(hasattr(module, "get_network_snapshot"), "Discovery API is missing")
        virtual = self.adapter(
            Name="Example VPN",
            InterfaceDescription="Wintun virtual adapter",
            HardwareInterface=False,
            IPv6Address="2001:db8::10",
            IPv6Gateway="fe80::1",
            IPv4Addresses=["192.0.2.10"],
            IPv6Addresses=["fe80::10%6", "2001:db8::10"],
            LinkSpeedMbps=1000.0,
            InterfaceMetric=25,
            RouteMetric=0,
        )
        counters = [{"Name": virtual["Name"], "ReceivedBytes": 40, "SentBytes": 60}]
        completed = subprocess.CompletedProcess(
            [], 0, json.dumps({"adapters": [virtual], "stats": counters}), ""
        )
        with patch.object(module.subprocess, "run", return_value=completed) as run:
            adapters, stats = module.get_network_snapshot()
        self.assertEqual(adapters, [virtual])
        self.assertEqual(stats, counters)
        arguments = run.call_args.args[0]
        command = arguments[-1]
        self.assertIn("Get-NetAdapter -IncludeHidden", command)
        self.assertIn("::/0", command)
        self.assertIn("0.0.0.0/0", command)
        self.assertIn("ReceiveLinkSpeed", command)
        self.assertGreater(run.call_args.kwargs["timeout"], 0)
        self.assertNotIn("shell", run.call_args.kwargs)
        for unsafe in ("Set-Net", "Disable-Net", "Remove-Net", "New-Net"):
            self.assertNotIn(unsafe, command)

    def test_snapshot_normalizes_singletons_and_discards_non_object_rows(self):
        module = self.monitor_module()
        adapter = self.adapter()
        counter = {"Name": "Wi-Fi", "ReceivedBytes": 40, "SentBytes": 60}
        with patch.object(
            module.subprocess,
            "run",
            return_value=subprocess.CompletedProcess(
                [], 0, json.dumps({"adapters": adapter, "stats": [None, counter, 3]}), ""
            ),
        ):
            self.assertEqual(module.get_network_snapshot(), ([adapter], [counter]))

    def test_malformed_snapshot_json_cannot_create_usable_paths(self):
        module = self.monitor_module()
        for raw in ("", "{broken", "[]", "null", "42", '{"adapters":42,"stats":null}'):
            with self.subTest(raw=raw), patch.object(
                module.subprocess,
                "run",
                return_value=subprocess.CompletedProcess([], 0, raw, ""),
            ):
                self.assertEqual(module.get_network_snapshot(), ([], []))

    def test_failed_or_timed_out_discovery_never_returns_partial_paths(self):
        module = self.monitor_module()
        cases = (
            OSError("PowerShell unavailable"),
            subprocess.TimeoutExpired("powershell.exe", 12),
            subprocess.CompletedProcess(
                [], 1, json.dumps({"adapters": [self.adapter()], "stats": []}), "failed"
            ),
        )
        for result in cases:
            kwargs = {"side_effect": result} if isinstance(result, Exception) else {"return_value": result}
            with self.subTest(result=type(result).__name__), patch.object(module.subprocess, "run", **kwargs):
                self.assertEqual(module.get_network_snapshot(), ([], []))

    def test_ipv6_only_default_route_produces_an_ipv6_bound_path(self):
        module = self.monitor_module()
        paths = module.paths_from_adapters([
            self.adapter(
                IPv4Address="",
                IPv4Gateway="",
                IPv6Address="2001:db8::10",
                IPv6Gateway="fe80::1",
                IPv6InterfaceIndex=16,
            )
        ])
        self.assertEqual(len(paths), 1)
        self.assertEqual(paths[0].ipv4_address, "")
        self.assertEqual(paths[0].gateway, "")
        self.assertEqual(paths[0].ipv6_address, "2001:db8::10")
        self.assertEqual(paths[0].ipv6_gateway, "fe80::1")
        self.assertEqual(paths[0].ipv6_interface_index, 16)

    def test_virtual_default_route_remains_eligible_with_numeric_metadata(self):
        module = self.monitor_module()
        row = self.adapter(
            Name="Cloudflare WARP",
            InterfaceDescription="WireGuard virtual tunnel",
            HardwareInterface=False,
            IPv4Address="10.7.0.2",
            IPv4Gateway="0.0.0.0",
            LinkSpeedMbps=1000.0,
            InterfaceMetric=40,
            RouteMetric=5,
        )
        paths = module.paths_from_adapters([row])
        self.assertEqual(len(paths), 1)
        self.assertTrue(paths[0].is_virtual)
        self.assertEqual(paths[0].adapter_name, "Cloudflare WARP")
        self.assertEqual(paths[0].link_speed_mbps, 1000.0)
        self.assertEqual(paths[0].metric, 45)
        self.assertEqual(paths[0].weight, 1.0)
        self.assertEqual(paths[0].gateway, "0.0.0.0")

    def test_discovery_chooses_usable_sources_from_address_lists(self):
        module = self.monitor_module()
        row = self.adapter(
            IPv4Address="",
            IPv4Addresses=["169.254.2.3", "192.0.2.20"],
            IPv6Address="",
            IPv6Addresses=["fe80::20%6", "::1", "2001:db8::20"],
            IPv6Gateway="fe80::1",
        )
        paths = module.paths_from_adapters([row])
        self.assertEqual(len(paths), 1)
        self.assertEqual(paths[0].ipv4_address, "192.0.2.20")
        self.assertEqual(paths[0].ipv6_address, "2001:db8::20")
        self.assertEqual(paths[0].ipv6_interface_index, 6)
        self.assertEqual(row["IPv6Addresses"][0], "fe80::20%6")

    def test_malformed_numeric_metadata_uses_safe_finite_defaults(self):
        module = self.monitor_module()
        row = self.adapter(LinkSpeedMbps="nan", InterfaceMetric="bad", RouteMetric=-7)
        paths = module.paths_from_adapters([row])
        self.assertEqual(len(paths), 1)
        self.assertEqual(paths[0].link_speed_mbps, 0.0)
        self.assertEqual(paths[0].metric, 0)

    def test_ipv6_only_metric_uses_the_ipv6_default_route(self):
        module = self.monitor_module()
        path = module.paths_from_adapters([
            self.adapter(
                IPv4Address="", IPv4Gateway="",
                IPv6Address="2001:db8::10", IPv6Gateway="fe80::1",
                InterfaceMetric=35, RouteMetric=0,
                IPv6InterfaceMetric=14, IPv6RouteMetric=256,
            )
        ])[0]
        self.assertEqual(path.metric, 270)

    def test_ipv6_egress_requires_a_real_ipv6_source_and_default_route(self):
        module = self.monitor_module()
        for source, gateway in (
            ("::ffff:192.0.2.10", "fe80::1"),
            ("fe80::10%6", "fe80::1"),
            ("", "fe80::1"),
            ("2001:db8::10", ""),
            ("bad-source", "fe80::1"),
        ):
            with self.subTest(source=source, gateway=gateway):
                row = self.adapter(
                    IPv4Address="", IPv4Gateway="",
                    IPv6Address=source, IPv6Gateway=gateway,
                )
                self.assertEqual(module.paths_from_adapters([row]), [])

    def test_snapshot_represents_absent_addresses_as_empty_values(self):
        module = self.monitor_module()
        row = self.adapter(
            IPv4Address=None, IPv6Address=None,
            IPv4Addresses=None, IPv6Addresses=None,
        )
        with patch.object(
            module.subprocess,
            "run",
            return_value=subprocess.CompletedProcess([], 0, json.dumps({"adapters": [row]}), ""),
        ):
            adapters, counters = module.get_network_snapshot()
        self.assertEqual(adapters[0]["IPv4Address"], "")
        self.assertEqual(adapters[0]["IPv6Address"], "")
        self.assertEqual(adapters[0]["IPv4Addresses"], [])
        self.assertEqual(adapters[0]["IPv6Addresses"], [])
        self.assertEqual(counters, [])
        self.assertIsNone(row["IPv4Address"])


class BoundProbeTests(unittest.TestCase):
    def test_ipv4_tcp_probe_uses_the_selected_source_address(self):
        module = importlib.import_module("network_monitor")
        self.assertTrue(hasattr(module, "probe_path"), "Bound probe API is missing")
        from proxy_engine import AdapterPath

        path = AdapterPath("loopback probe", 1, "127.0.0.2", "127.0.0.1")
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as origin:
            origin.bind(("127.0.0.1", 0))
            origin.listen(1)
            origin.settimeout(2)
            latency = module.probe_path(
                path, family=socket.AF_INET, timeout=1,
                targets=[origin.getsockname()],
            )
            self.assertIsInstance(latency, float)
            self.assertGreaterEqual(latency, 0)
            accepted, peer = origin.accept()
            accepted.close()
        self.assertEqual(peer[0], "127.0.0.2")

    def test_ipv6_only_tcp_probe_binds_loopback_with_zero_scope(self):
        module = importlib.import_module("network_monitor")
        from proxy_engine import AdapterPath

        path = AdapterPath(
            "IPv6 loopback probe", 1, "", "", ipv6_address="::1",
            ipv6_gateway="::1", ipv6_interface_index=1,
        )
        with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as origin:
            origin.bind(("::1", 0))
            origin.listen(1)
            origin.settimeout(2)
            latency = module.probe_path(path, timeout=1, targets=[origin.getsockname()])
            self.assertIsInstance(latency, float)
            self.assertGreaterEqual(latency, 0)
            accepted, peer = origin.accept()
            accepted.close()
        self.assertEqual(peer[0], "::1")

    def test_ipv6_link_local_source_uses_the_selected_interface_scope(self):
        module = importlib.import_module("network_monitor")
        from proxy_engine import AdapterPath

        path = AdapterPath(
            "Scoped probe", 6, "", "", ipv6_address="fe80::10%6",
            ipv6_gateway="fe80::1", ipv6_interface_index=16,
        )
        with patch.object(module.socket, "socket") as factory:
            sock = factory.return_value.__enter__.return_value
            sock.connect_ex.return_value = 0
            latency = module.probe_path(
                path, family=socket.AF_INET6, targets=[("fe80::1", 443, 0, 16)]
            )
        self.assertIsInstance(latency, float)
        sock.bind.assert_called_once_with(("fe80::10", 0, 0, 16))
        sock.setsockopt.assert_called_once_with(
            socket.IPPROTO_IPV6, getattr(socket, "IPV6_UNICAST_IF", 31), 16
        )

    def test_malformed_or_absent_family_never_opens_an_unbound_socket(self):
        module = importlib.import_module("network_monitor")
        from proxy_engine import AdapterPath

        cases = (
            (AdapterPath("no index", 0, "192.0.2.10", "192.0.2.1"), socket.AF_INET, None),
            (AdapterPath("no IPv6", 6, "192.0.2.10", "192.0.2.1"), socket.AF_INET6, None),
            (AdapterPath("bad source", 6, "hostname.example", "192.0.2.1"), socket.AF_INET, None),
            (AdapterPath("wildcard source", 6, "0.0.0.0", "192.0.2.1"), socket.AF_INET, None),
            (AdapterPath("no DNS", 6, "192.0.2.10", "192.0.2.1"), socket.AF_INET, [("localhost", 443)]),
        )
        for path, family, targets in cases:
            with self.subTest(path=path.name), patch.object(module.socket, "socket") as factory:
                self.assertIsNone(module.probe_path(path, family=family, targets=targets))
                factory.assert_not_called()


    def test_cancellation_interrupts_an_inflight_connect_and_closes_its_probe_socket(self):
        module = importlib.import_module("network_monitor")
        from proxy_engine import AdapterPath
        entered = threading.Event()
        cancelled = threading.Event()
        results = []

        def blocked_connect(target):
            entered.set()
            time.sleep(0.8)

        def pending_select(readers, writers, errors, timeout):
            entered.set()
            time.sleep(min(timeout, 0.01))
            return [], [], []

        with patch.object(module.socket, "socket") as factory, patch.object(select, "select", side_effect=pending_select):
            sock = factory.return_value.__enter__.return_value
            sock.connect.side_effect = blocked_connect
            sock.connect_ex.return_value = 10035  # WSAEWOULDBLOCK, not a fabricated live observation.
            path = AdapterPath("cancel probe", 6, "192.0.2.10", "192.0.2.1")
            worker = threading.Thread(target=lambda: results.append(module.probe_path(
                path, timeout=0.8, targets=[("198.51.100.1", 443)], stop_event=cancelled,
            )))
            worker.start()
            try:
                self.assertTrue(entered.wait(1))
                cancelled.set()
                worker.join(timeout=0.3)
                self.assertFalse(worker.is_alive(), "Cancellation waited for the full TCP timeout.")
                self.assertEqual(results, [None])
                factory.return_value.__exit__.assert_called_once()
            finally:
                cancelled.set()
                worker.join(timeout=1)


class ControlledProbe:
    """Drive a real monitor worker without changing the machine's network."""

    def __init__(self):
        self.calls = Queue()
        self.results = Queue()

    def __call__(self, path, *, family=None, timeout=1.5, stop_event=None):
        self.calls.put((path, family, threading.current_thread().name))
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if stop_event is not None and stop_event.is_set():
                return None
            try:
                result = self.results.get(timeout=0.01)
                if isinstance(result, Exception):
                    raise result
                return result
            except Empty:
                pass
        return None


class HealthMonitorTests(unittest.TestCase):
    @staticmethod
    def path(**overrides):
        from proxy_engine import AdapterPath
        values = dict(name="Wi-Fi", interface_index=6, ipv4_address="192.0.2.10", gateway="192.0.2.1")
        values.update(overrides)
        return AdapterPath(**values)

    def test_unprobed_paths_are_usable_without_claiming_measured_health(self):
        module = importlib.import_module("network_monitor")
        self.assertTrue(hasattr(module, "HealthMonitor"), "Health monitor API is missing")
        monitor = module.HealthMonitor()
        path = self.path()
        monitor.update_paths([path])
        self.assertEqual(monitor.healthy_paths(), [path])
        entry = monitor.snapshot()[6]
        self.assertEqual(entry["health"], "unknown")
        self.assertIsNone(entry["latency_ms"])
        self.assertIsNone(entry["loss_percent"])
        self.assertIn("TCP", entry["message"])

    def wait_for(self, predicate, timeout=2):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if predicate():
                return
            threading.Event().wait(0.005)
        self.fail("The asynchronous monitor did not reach the expected state.")

    def test_failed_probes_exclude_new_flows_only_after_failure_threshold(self):
        module = importlib.import_module("network_monitor")
        self.assertTrue(hasattr(module.HealthMonitor, "start"), "Asynchronous probing is missing")
        probe = ControlledProbe()
        monitor = module.HealthMonitor(interval=0.01, probe=probe, probe_timeout=1, max_workers=1)
        path = self.path()
        monitor.update_paths([path])
        monitor.start()
        try:
            for count in (1, 2, 3):
                used_path, family, thread_name = probe.calls.get(timeout=2)
                self.assertEqual(used_path, path)
                self.assertEqual(family, socket.AF_INET)
                self.assertNotEqual(thread_name, threading.current_thread().name)
                probe.results.put(None)
                self.wait_for(lambda: monitor.snapshot()[6]["samples"] == count)
                self.assertEqual(monitor.healthy_paths(), [path] if count < 3 else [])
            entry = monitor.snapshot()[6]
            self.assertEqual(entry["health"], "unhealthy")
            self.assertEqual(entry["loss_percent"], 100.0)
            self.assertIsNone(entry["latency_ms"])
            self.assertIn("TCP", entry["message"])
        finally:
            monitor.stop()

    def test_recovery_requires_consecutive_successes_before_readmission(self):
        module = importlib.import_module("network_monitor")
        probe = ControlledProbe()
        monitor = module.HealthMonitor(
            interval=0.01, failure_threshold=2, recovery_threshold=2,
            probe=probe, probe_timeout=1, max_workers=1,
        )
        path = self.path()
        monitor.update_paths([path])
        monitor.start()
        try:
            sequence = [None, None, 10.0, None, 20.0, 30.0]
            for count, latency in enumerate(sequence, 1):
                probe.calls.get(timeout=2)
                probe.results.put(latency)
                self.wait_for(lambda: monitor.snapshot()[6]["samples"] == count)
                expected = [path] if count == 1 or count == len(sequence) else []
                self.assertEqual(monitor.healthy_paths(), expected)
            entry = monitor.snapshot()[6]
            self.assertEqual(entry["health"], "healthy")
            self.assertEqual(entry["latency_ms"], sum(value for value in sequence if value is not None) / 3)
            self.assertEqual(entry["loss_percent"], sequence.count(None) / len(sequence) * 100)
        finally:
            monitor.stop()

    def test_ipv6_only_health_is_probed_in_its_own_address_family(self):
        module = importlib.import_module("network_monitor")
        probe = ControlledProbe()
        monitor = module.HealthMonitor(
            interval=0.01, failure_threshold=1, probe=probe, probe_timeout=1, max_workers=1,
        )
        path = self.path(ipv4_address="", gateway="", ipv6_address="2001:db8::10", ipv6_gateway="fe80::1")
        monitor.update_paths([path])
        monitor.start()
        try:
            used_path, family, _ = probe.calls.get(timeout=2)
            self.assertEqual(used_path, path)
            self.assertEqual(family, socket.AF_INET6)
            probe.results.put(None)
            self.wait_for(lambda: monitor.snapshot()[6]["samples"] == 1)
            self.assertEqual(monitor.healthy_paths(), [])
            self.assertEqual(monitor.snapshot()[6]["health"], "unhealthy")
        finally:
            monitor.stop()

    def test_dual_stack_failure_narrows_only_the_failed_family_for_new_flows(self):
        module = importlib.import_module("network_monitor")
        probe = ControlledProbe()
        monitor = module.HealthMonitor(
            interval=0.01, failure_threshold=1, probe=probe, probe_timeout=1, max_workers=1,
        )
        path = self.path(ipv6_address="2001:db8::10", ipv6_gateway="fe80::1", ipv6_interface_index=6)
        monitor.update_paths([path])
        monitor.start()
        try:
            observed = []
            for count in (1, 2):
                _, family, _ = probe.calls.get(timeout=2)
                observed.append(family)
                probe.results.put(12.0 if family == socket.AF_INET else None)
                self.wait_for(lambda: monitor.snapshot()[6]["samples"] == count)
            self.assertEqual(set(observed), {socket.AF_INET, socket.AF_INET6})
            healthy = monitor.healthy_paths()
            self.assertEqual(len(healthy), 1)
            self.assertEqual(healthy[0].ipv4_address, path.ipv4_address)
            self.assertEqual(healthy[0].ipv6_address, "")
            self.assertEqual(healthy[0].ipv6_gateway, "")
            self.assertEqual(path.ipv6_address, "2001:db8::10")
            entry = monitor.snapshot()[6]
            self.assertEqual(entry["health"], "degraded")
            self.assertEqual(entry["families"]["ipv4"]["health"], "healthy")
            self.assertEqual(entry["families"]["ipv6"]["health"], "unhealthy")
        finally:
            monitor.stop()

    def test_metadata_refresh_preserves_failed_health_hysteresis(self):
        module = importlib.import_module("network_monitor")
        probe = ControlledProbe()
        monitor = module.HealthMonitor(
            interval=0.01, failure_threshold=1, probe=probe, probe_timeout=1, max_workers=1,
        )
        path = self.path()
        monitor.update_paths([path])
        monitor.start()
        try:
            probe.calls.get(timeout=2)
            probe.results.put(None)
            self.wait_for(lambda: monitor.snapshot()[6]["samples"] == 1)
            self.assertEqual(monitor.healthy_paths(), [])
            refreshed = self.path(link_speed_mbps=1000, metric=12, weight=2.0)
            monitor.update_paths([refreshed])
            self.assertEqual(monitor.healthy_paths(), [])
            self.assertEqual(monitor.snapshot()[6]["health"], "unhealthy")
            self.assertEqual(monitor.snapshot()[6]["samples"], 1)
        finally:
            monitor.stop()

    def test_source_identity_change_discards_stale_probe_results(self):
        module = importlib.import_module("network_monitor")
        probe = ControlledProbe()
        monitor = module.HealthMonitor(
            interval=0.01, failure_threshold=1, probe=probe, probe_timeout=1, max_workers=1,
        )
        old = self.path()
        monitor.update_paths([old])
        monitor.start()
        try:
            probe.calls.get(timeout=2)
            probe.results.put(None)
            self.wait_for(lambda: monitor.snapshot()[6]["samples"] == 1)
            probe.calls.get(timeout=2)  # Hold a probe for the old source in flight.
            changed = self.path(ipv4_address="192.0.2.20", gateway="192.0.2.254")
            monitor.update_paths([changed])
            self.assertEqual(monitor.healthy_paths(), [changed])
            self.assertEqual(monitor.snapshot()[6]["health"], "unknown")
            probe.results.put(8.0)
            used_path, _, _ = probe.calls.get(timeout=2)
            self.assertEqual(used_path, changed)
            self.assertEqual(monitor.snapshot()[6]["samples"], 0)
            self.assertEqual(old.ipv4_address, "192.0.2.10")
            probe.results.put(None)
            self.wait_for(lambda: monitor.snapshot()[6]["samples"] == 1)
            self.assertEqual(monitor.healthy_paths(), [])
        finally:
            monitor.stop()


    def test_tcp_latency_and_failure_rate_use_a_bounded_rolling_window(self):
        module = importlib.import_module("network_monitor")
        self.assertIn("history_size", inspect.signature(module.HealthMonitor).parameters)
        probe = ControlledProbe()
        monitor = module.HealthMonitor(interval=0.01, probe=probe, probe_timeout=1, history_size=3)
        monitor.update_paths([self.path()])
        monitor.start()
        try:
            sequence = [None, None, 10.0, 20.0, 30.0]
            for count, result in enumerate(sequence, 1):
                probe.calls.get(timeout=2)
                probe.results.put(result)
                self.wait_for(lambda: monitor.snapshot()[6]["probes_total"] == count)
            entry = monitor.snapshot()[6]
            self.assertEqual(entry["samples"], 3)
            self.assertEqual(entry["probes_total"], len(sequence))
            self.assertEqual(entry["loss_percent"], 0.0)
            self.assertEqual(entry["latency_ms"], sum(sequence[-3:]) / 3)
            self.assertIn("TCP probe failure rate", entry["message"])
        finally:
            monitor.stop()

    def test_invalid_probe_results_never_count_as_success(self):
        module = importlib.import_module("network_monitor")
        probe = ControlledProbe()
        monitor = module.HealthMonitor(
            interval=0.01, failure_threshold=1, recovery_threshold=2,
            probe=probe, probe_timeout=1, max_workers=1,
        )
        path = self.path()
        monitor.update_paths([path])
        monitor.start()
        try:
            invalid = [float("nan"), float("inf"), -1.0, True, "bad", RuntimeError("probe failure")]
            for count, result in enumerate(invalid, 1):
                probe.calls.get(timeout=2)
                probe.results.put(result)
                self.wait_for(lambda: monitor.snapshot()[6]["probes_total"] == count)
                self.assertEqual(monitor.healthy_paths(), [])
            self.assertEqual(monitor.snapshot()[6]["loss_percent"], 100.0)
            self.assertIsNone(monitor.snapshot()[6]["latency_ms"])
            for count, result in enumerate((0.0, 2.0), len(invalid) + 1):
                probe.calls.get(timeout=2)
                probe.results.put(result)
                self.wait_for(lambda: monitor.snapshot()[6]["probes_total"] == count)
            self.assertEqual(monitor.healthy_paths(), [path])
            self.assertEqual(monitor.snapshot()[6]["latency_ms"], sum((0.0, 2.0)) / 2)
        finally:
            monitor.stop()

    def test_worker_limit_allows_another_path_to_progress_during_a_slow_probe(self):
        module = importlib.import_module("network_monitor")
        self.assertIn("max_workers", inspect.signature(module.HealthMonitor).parameters)
        entered = threading.Event()
        release = threading.Event()
        lock = threading.Lock()
        active = 0
        peak = 0

        def probe(path, *, family, timeout, stop_event=None):
            nonlocal active, peak
            with lock:
                active += 1
                peak = max(peak, active)
            try:
                if path.interface_index == 6:
                    entered.set()
                    release.wait(timeout)
                return 5.0
            finally:
                with lock:
                    active -= 1

        monitor = module.HealthMonitor(interval=1, probe=probe, probe_timeout=1, max_workers=2)
        slow = self.path()
        fast = self.path(name="Ethernet", interface_index=18, ipv4_address="198.51.100.10", gateway="198.51.100.1")
        monitor.update_paths([slow, fast])
        started = time.monotonic()
        monitor.start()
        try:
            self.assertLess(time.monotonic() - started, 0.3)
            self.assertTrue(entered.wait(1))
            self.wait_for(lambda: monitor.snapshot()[18]["probes_total"] >= 1, timeout=0.5)
            self.assertEqual(monitor.snapshot()[6]["probes_total"], 0)
            self.assertEqual(monitor.healthy_paths(), [slow, fast])
            self.assertEqual(peak, 2)
            started = time.monotonic()
            monitor.update_paths([slow, fast])
            monitor.snapshot()
            self.assertLess(time.monotonic() - started, 0.3)
        finally:
            release.set()
            monitor.stop()

    def test_stop_cancels_and_joins_bounded_workers_without_touching_data_sockets(self):
        module = importlib.import_module("network_monitor")
        entered = Queue()

        def waiting_probe(path, *, family, timeout, stop_event=None):
            entered.put(threading.current_thread())
            if stop_event is None:
                time.sleep(timeout)
            else:
                stop_event.wait(timeout)
            return None

        monitor = module.HealthMonitor(
            interval=30, probe=waiting_probe, probe_timeout=0.8, max_workers=3,
        )
        paths = [self.path(interface_index=index) for index in range(2, 12)]
        monitor.update_paths(paths)
        client, peer = socket.socketpair()
        try:
            monitor.start()
            workers = [entered.get(timeout=1) for _ in range(3)]
            monitor.start()  # Idempotent: never spawn duplicate workers.
            self.assertEqual(len(set(workers)), 3)
            client.sendall(b"before stop")
            self.assertEqual(peer.recv(64), b"before stop")
            started = time.monotonic()
            monitor.stop()
            self.assertLess(time.monotonic() - started, 0.3)
            self.assertFalse(any(worker.is_alive() for worker in workers))
            monitor.stop()
            client.sendall(b"existing flow remains open")
            self.assertEqual(peer.recv(64), b"existing flow remains open")
        finally:
            monitor.stop()
            client.close()
            peer.close()


    def test_gateway_ping_loss_has_its_own_rolling_window_without_excluding_tcp_alive_paths(self):
        module = importlib.import_module("network_monitor")
        self.assertIn("ping", inspect.signature(module.HealthMonitor).parameters,
                      "Separate gateway ping injection is missing")
        tcp = ControlledProbe()
        sequence = [None, 10.0, None, 30.0]
        pending = iter(sequence)
        order = []

        def ping(path, *, family, timeout, stop_event):
            self.assertEqual(family, socket.AF_INET)
            self.assertLessEqual(timeout, .5)
            order.append("ping")
            return next(pending)

        monitor = module.HealthMonitor(interval=.01, failure_threshold=1, probe=tcp,
                                       ping=ping, probe_timeout=1, history_size=3, max_workers=1)
        path = self.path()
        monitor.update_paths([path])
        monitor.start()
        try:
            for count in range(1, len(sequence) + 1):
                tcp.calls.get(timeout=1)
                self.assertEqual(len(order), count, "TCP ran before gateway ping")
                tcp.results.put(50.0)
                self.wait_for(lambda: monitor.snapshot()[6]["probes_total"] == count)
                self.assertEqual(monitor.healthy_paths(), [path])
            row = monitor.snapshot()[6]
            for entry in (row, row["families"]["ipv4"]):
                self.assertEqual(entry["gateway_latency_ms"], 20.0)
                self.assertAlmostEqual(entry["packet_loss_percent"], 100 / 3)
                self.assertEqual(entry["ping_samples"], 3)
                self.assertEqual(entry["ping_probes_total"], 4)
                self.assertEqual(entry["latency_ms"], 50.0)
                self.assertEqual(entry["loss_percent"], 0.0)
                self.assertIn("firewall", entry["message"])
                self.assertIn("gateway", entry["message"])
        finally:
            monitor.stop()


    def test_stop_during_bounded_ping_skips_tcp_and_discards_both_samples(self):
        module = importlib.import_module("network_monitor")
        from unittest.mock import Mock
        entered = Queue()
        tcp = Mock(return_value=10.0)

        def ping(path, *, family, timeout, stop_event):
            entered.put(threading.current_thread())
            time.sleep(timeout)  # Models a synchronous native request, max 500ms.
            return None

        monitor = module.HealthMonitor(probe=tcp, ping=ping, probe_timeout=.8, max_workers=2)
        monitor.update_paths([self.path(interface_index=6), self.path(interface_index=7)])
        monitor.start()
        workers = [entered.get(timeout=1) for _ in range(2)]
        try:
            started = time.monotonic()
            monitor.stop()
            self.assertLess(time.monotonic() - started, .75)
            self.assertFalse(any(worker.is_alive() for worker in workers))
            tcp.assert_not_called()
            for row in monitor.snapshot().values():
                self.assertEqual(row["ping_samples"], 0)
                self.assertEqual(row["samples"], 0)
        finally:
            monitor.stop()


    def test_invalid_monitor_parameters_cannot_spawn_unbounded_workers_or_spin(self):
        module = importlib.import_module("network_monitor")
        invalid = {
            "max_workers": [0, -1, 33, 1.5, True],
            "interval": [0, -1, float("nan"), float("inf"), 3601, True],
            "probe_timeout": [0, -1, float("nan"), float("inf"), 31, "1"],
            "failure_threshold": [0, -1, 1.5, True, 10001],
            "recovery_threshold": [0, -1, 1.5, True, 10001],
            "history_size": [0, -1, 1.5, True, 10001],
        }
        for key, values in invalid.items():
            for value in values:
                with self.subTest(key=key, value=value):
                    with self.assertRaisesRegex(ValueError, key):
                        module.HealthMonitor(**{key: value})


    def test_onlink_default_route_has_no_gateway_ping_samples_but_keeps_tcp_health(self):
        module = importlib.import_module("network_monitor")
        from unittest.mock import Mock
        tcp = ControlledProbe()
        ping = Mock(return_value=10.0)
        monitor = module.HealthMonitor(probe=tcp, ping=ping, interval=30, max_workers=1)
        path = self.path(gateway="0.0.0.0", is_virtual=True)
        monitor.update_paths([path])
        monitor.start()
        try:
            tcp.calls.get(timeout=1)
            tcp.results.put(40.0)
            self.wait_for(lambda: monitor.snapshot()[6]["probes_total"] == 1)
            ping.assert_not_called()
            row = monitor.snapshot()[6]
            self.assertIsNone(row["packet_loss_percent"])
            self.assertIsNone(row["gateway_latency_ms"])
            self.assertEqual(row["ping_samples"], 0)
            self.assertEqual(monitor.healthy_paths(), [path])
        finally:
            monitor.stop()


    def test_custom_tcp_probe_skips_native_ping_unless_explicitly_injected(self):
        module = importlib.import_module("network_monitor")
        tcp = ControlledProbe()
        with patch.object(module, "ping_gateway") as ping:
            monitor = module.HealthMonitor(probe=tcp, interval=30, max_workers=1)
            monitor.update_paths([self.path()])
            monitor.start()
            try:
                tcp.calls.get(timeout=1)
                tcp.results.put(10.0)
                self.wait_for(lambda: monitor.snapshot()[6]["probes_total"] == 1)
                ping.assert_not_called()
                row = monitor.snapshot()[6]
                self.assertIsNone(row["packet_loss_percent"])
                self.assertIsNone(row["gateway_latency_ms"])
                self.assertEqual(row["ping_probes_total"], 0)
            finally:
                monitor.stop()

    def test_default_monitor_calls_gateway_ping_before_source_bound_tcp(self):
        module = importlib.import_module("network_monitor")
        tcp = ControlledProbe()
        with patch.object(module, "ping_gateway", return_value=4.0) as ping, \
                patch.object(module, "probe_path", tcp):
            monitor = module.HealthMonitor(interval=30, probe_timeout=.2, max_workers=1)
            path = self.path()
            monitor.update_paths([path])
            initial = monitor.snapshot()[6]
            self.assertIsNone(initial["packet_loss_percent"])
            self.assertIsNone(initial["gateway_latency_ms"])
            monitor.start()
            try:
                tcp.calls.get(timeout=1)
                ping.assert_called_once_with(path, family=socket.AF_INET, timeout=.2,
                                             stop_event=monitor._stop_event)
                tcp.results.put(20.0)
                self.wait_for(lambda: monitor.snapshot()[6]["probes_total"] == 1)
                self.assertEqual(monitor.snapshot()[6]["gateway_latency_ms"], 4.0)
                self.assertEqual(monitor.snapshot()[6]["packet_loss_percent"], 0.0)
            finally:
                monitor.stop()

    def test_ping_telemetry_is_separate_per_family_and_resets_only_changed_source_identity(self):
        module = importlib.import_module("network_monitor")
        tcp = ControlledProbe()

        def ping(path, *, family, timeout, stop_event):
            return None if family == socket.AF_INET else 12.0

        monitor = module.HealthMonitor(probe=tcp, ping=ping, interval=30,
                                       failure_threshold=1, max_workers=1)
        path = self.path(ipv6_address="2001:db8::10", ipv6_gateway="fe80::1", ipv6_interface_index=16)
        monitor.update_paths([path])
        monitor.start()
        try:
            for count in (1, 2):
                _, family, _ = tcp.calls.get(timeout=1)
                tcp.results.put(30.0 if family == socket.AF_INET else None)
                self.wait_for(lambda: monitor.snapshot()[6]["probes_total"] == count)
            row = monitor.snapshot()[6]
            self.assertEqual(row["packet_loss_percent"], 50.0)
            self.assertEqual(row["gateway_latency_ms"], 12.0)
            self.assertEqual(row["families"]["ipv4"]["packet_loss_percent"], 100.0)
            self.assertIsNone(row["families"]["ipv4"]["gateway_latency_ms"])
            self.assertEqual(row["families"]["ipv6"]["packet_loss_percent"], 0.0)
            self.assertEqual(row["families"]["ipv6"]["gateway_latency_ms"], 12.0)
            healthy = monitor.healthy_paths()[0]
            self.assertEqual(healthy.ipv4_address, path.ipv4_address)
            self.assertEqual(healthy.ipv6_address, "")
            refreshed = self.path(ipv6_address=path.ipv6_address, ipv6_gateway=path.ipv6_gateway,
                                  ipv6_interface_index=16, link_speed_mbps=1000)
            monitor.update_paths([refreshed])
            self.assertEqual(monitor.snapshot()[6]["ping_samples"], 2)
            changed = self.path(gateway="192.0.2.254", ipv6_address=path.ipv6_address,
                                ipv6_gateway=path.ipv6_gateway, ipv6_interface_index=16)
            monitor.update_paths([changed])
            changed_row = monitor.snapshot()[6]["families"]
            self.assertEqual(changed_row["ipv4"]["ping_samples"], 0)
            self.assertIsNone(changed_row["ipv4"]["packet_loss_percent"])
            self.assertEqual(changed_row["ipv6"]["ping_samples"], 1)
        finally:
            monitor.stop()

    def test_invalid_ping_results_count_as_nonreply_not_tcp_failure(self):
        module = importlib.import_module("network_monitor")
        tcp = ControlledProbe()
        invalid = [float("nan"), float("inf"), True, "bad", -1, RuntimeError("ICMP unavailable")]
        sequence = iter(invalid + [0.0, 2.0])

        def ping(path, *, family, timeout, stop_event):
            value = next(sequence)
            if isinstance(value, Exception):
                raise value
            return value

        monitor = module.HealthMonitor(probe=tcp, ping=ping, interval=.01,
                                       failure_threshold=1, history_size=2, max_workers=1)
        path = self.path()
        monitor.update_paths([path])
        monitor.start()
        try:
            for count in range(1, len(invalid) + 3):
                tcp.calls.get(timeout=1)
                tcp.results.put(15.0)
                self.wait_for(lambda: monitor.snapshot()[6]["probes_total"] == count)
                self.assertEqual(monitor.healthy_paths(), [path])
                if count <= len(invalid):
                    self.assertEqual(monitor.snapshot()[6]["packet_loss_percent"], 100.0)
            self.assertEqual(monitor.snapshot()[6]["packet_loss_percent"], 0.0)
            self.assertEqual(monitor.snapshot()[6]["gateway_latency_ms"], 1.0)
        finally:
            monitor.stop()


if __name__ == "__main__":
    unittest.main()
