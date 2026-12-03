from __future__ import annotations

from pathlib import Path
import socket
import socketserver
import struct
import sys
import threading
import time
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from proxy_engine import AdapterPath, LocalProxyEngine, PathScheduler  # noqa: E402
import proxy_engine  # noqa: E402


class HTTPOrigin(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.recv(16 * 1024)
        self.request.sendall(
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK"
        )


class EchoOrigin(socketserver.BaseRequestHandler):
    def handle(self):
        payload = bytearray()
        while True:
            chunk = self.request.recv(4096)
            if not chunk:
                break
            payload.extend(chunk)
        self.request.sendall(payload)


class TestServer(socketserver.ThreadingTCPServer):
    __test__ = False  # A protocol fixture, not a pytest test case.
    allow_reuse_address = True
    daemon_threads = True


def read_until(sock: socket.socket, marker: bytes) -> bytes:
    result = bytearray()
    while marker not in result:
        chunk = sock.recv(4096)
        if not chunk:
            break
        result.extend(chunk)
    return bytes(result)


class PathSchedulerTests(unittest.TestCase):
    def test_parallel_connections_to_same_host_rotate_over_all_paths(self):
        first = AdapterPath("Ethernet", 18, "192.0.2.10", "192.0.2.1")
        second = AdapterPath("Wi-Fi", 6, "198.51.100.10", "198.51.100.1")
        scheduler = PathScheduler([first, second])
        self.assertEqual(scheduler.ordered_paths("download.example"), (first, second))
        self.assertEqual(scheduler.ordered_paths("download.example"), (second, first))

    def test_weighted_round_robin_honors_adapter_weights(self):
        self.assertIn("weight", AdapterPath.__dataclass_fields__)
        fast = AdapterPath("Fast", 18, "192.0.2.10", "192.0.2.1", weight=3.0)
        slow = AdapterPath("Slow", 6, "198.51.100.10", "198.51.100.1", weight=1.0)
        scheduler = PathScheduler([fast, slow])
        names = [scheduler.ordered_paths("same.example")[0].name for _ in range(40)]
        self.assertEqual(names.count("Fast"), 30)
        self.assertEqual(names.count("Slow"), 10)

    def test_same_host_stays_on_one_path_and_new_hosts_are_distributed(self):
        first = AdapterPath("Ethernet", 18, "192.0.2.10", "192.0.2.1")
        second = AdapterPath("Wi-Fi", 6, "198.51.100.10", "198.51.100.1")
        scheduler = PathScheduler([first, second], host_affinity=True)

        self.assertEqual(scheduler.ordered_paths("speedtest.net"), (first, second))
        self.assertEqual(scheduler.ordered_paths("SPEEDTEST.NET."), (first, second))
        self.assertEqual(scheduler.ordered_paths("another-site.example"), (second, first))
        self.assertEqual(scheduler.ordered_paths("speedtest.net"), (first, second))

    def test_supports_more_than_two_paths(self):
        paths = [
            AdapterPath(f"Link {index}", index, f"192.0.2.{index}", "192.0.2.1")
            for index in range(1, 4)
        ]
        scheduler = PathScheduler(paths)
        self.assertEqual(scheduler.ordered_paths("one.example"), tuple(paths))
        self.assertEqual(scheduler.ordered_paths("two.example"), tuple(paths[1:] + paths[:1]))
        self.assertEqual(scheduler.ordered_paths("three.example"), tuple(paths[2:] + paths[:2]))

    def test_successful_fallback_becomes_host_affinity(self):
        first = AdapterPath("Ethernet", 18, "192.0.2.10", "192.0.2.1")
        second = AdapterPath("Wi-Fi", 6, "198.51.100.10", "198.51.100.1")
        scheduler = PathScheduler([first, second], host_affinity=True)
        scheduler.ordered_paths("site.example")
        scheduler.prefer("site.example", second)
        self.assertEqual(scheduler.ordered_paths("site.example"), (second, first))

    def test_path_updates_allow_degraded_single_link_and_recovery(self):
        first = AdapterPath("Ethernet", 18, "192.0.2.10", "192.0.2.1")
        second = AdapterPath("Wi-Fi", 6, "198.51.100.10", "198.51.100.1")
        scheduler = PathScheduler([first, second])
        self.assertTrue(hasattr(scheduler, "update_paths"), "Live pool updates are missing")
        scheduler.update_paths([second])
        self.assertEqual(scheduler.ordered_paths("same.example"), (second,))
        scheduler.update_paths([])
        self.assertEqual(scheduler.ordered_paths("same.example"), ())
        scheduler.update_paths([first, second])
        self.assertEqual({scheduler.ordered_paths("same.example")[0] for _ in range(4)}, {first, second})

    def test_least_loaded_uses_connection_load_and_releases_it(self):
        first = AdapterPath("Ethernet", 18, "192.0.2.10", "192.0.2.1")
        second = AdapterPath("Wi-Fi", 6, "198.51.100.10", "198.51.100.1")
        self.assertTrue(hasattr(PathScheduler, "connection_opened"), "Load accounting is missing")
        scheduler = PathScheduler([first, second], strategy="least_loaded")
        scheduler.connection_opened(first)
        self.assertEqual(scheduler.ordered_paths("same.example")[0], second)
        scheduler.connection_closed(first)
        self.assertEqual(scheduler.load_snapshot().get(first, 0), 0)

    def test_dual_stack_path_preserves_windows_metadata(self):
        fields = {"ipv6_address", "ipv6_gateway", "ipv6_interface_index", "adapter_name", "is_virtual", "metric", "link_speed_mbps"}
        self.assertTrue(fields.issubset(AdapterPath.__dataclass_fields__), "Dual-stack adapter metadata is missing")
        path = AdapterPath("Virtual uplink", 22, ipv6_address="2001:db8::2",
                           ipv6_gateway="fe80::1", ipv6_interface_index=22,
                           adapter_name="Virtual 1", is_virtual=True, metric=5, link_speed_mbps=100.0)
        self.assertEqual(path.ipv4_address, "")
        self.assertEqual(path.ipv6_address, "2001:db8::2")
        self.assertEqual(path.adapter_name, "Virtual 1")

    def test_invalid_weights_are_rejected_before_scheduling(self):
        good = AdapterPath("Good", 1, "127.0.0.1", "127.0.0.1")
        for weight in (0.0, -1.0, float("nan"), float("inf")):
            with self.subTest(weight=weight):
                bad = AdapterPath("Bad", 2, "127.0.0.1", "127.0.0.1", weight=weight)
                with self.assertRaisesRegex(ValueError, "weight"):
                    PathScheduler([good, bad])
                scheduler = PathScheduler([good])
                with self.assertRaisesRegex(ValueError, "weight"):
                    scheduler.update_paths([bad])

    def test_engine_accepts_explicit_scheduling_strategy_and_affinity(self):
        import inspect
        self.assertIn("strategy", inspect.signature(LocalProxyEngine).parameters, "Engine scheduling controls are missing")
        path = AdapterPath("Loopback", 1, "127.0.0.1", "127.0.0.1")
        engine = LocalProxyEngine([path], strategy="least_loaded", host_affinity=True)
        self.assertEqual(engine.scheduler.strategy, "least_loaded")
        self.assertTrue(engine.scheduler._host_affinity)

    def test_least_loaded_counts_live_flows_across_path_metadata_updates(self):
        from dataclasses import replace
        first = AdapterPath("First", 18, "192.0.2.10", "192.0.2.1", ipv6_address="2001:db8::18")
        second = AdapterPath("Second", 6, "198.51.100.10", "198.51.100.1")
        scheduler = PathScheduler([first, second], strategy="least_loaded")
        scheduler.connection_opened(first)
        updated = replace(first, ipv6_address="", metric=10)
        scheduler.update_paths([updated, second])
        self.assertEqual(scheduler.ordered_paths("same.example")[0], second, "Metadata changes lost live interface load accounting")
        scheduler.connection_closed(first)
        self.assertEqual(scheduler.load_snapshot().get(updated, 0), 0)

    def test_affinity_cannot_remember_a_path_removed_before_lock_acquisition(self):
        first = AdapterPath("First", 18, "192.0.2.10", "192.0.2.1")
        second = AdapterPath("Second", 6, "198.51.100.10", "198.51.100.1")
        scheduler = PathScheduler([first, second], host_affinity=True)
        class PoolChangesBeforeLock:
            def __enter__(self):
                scheduler._paths = (second,)
                scheduler._current_weights = [0.0]
            def __exit__(self, *_args):
                return False
        scheduler._lock = PoolChangesBeforeLock()
        scheduler.prefer("racy.example", first)
        self.assertNotIn("racy.example", scheduler._host_paths, "Affinity stored a stale path outside the pool lock")
        self.assertEqual(scheduler.ordered_paths("racy.example"), (second,))

    def test_load_snapshot_omits_zero_rows_and_distinguishes_unindexed_sources(self):
        first = AdapterPath("First alias", 0, "127.0.0.2")
        second = AdapterPath("Second alias", 0, "127.0.0.3")
        scheduler = PathScheduler([first, second], strategy="least_loaded")
        scheduler.connection_opened(first)
        self.assertEqual(scheduler.load_snapshot(), {first: 1}, "Distinct source paths with no interface id were merged")
        scheduler.update_paths([second])
        self.assertEqual(scheduler.load_snapshot(), {first: 1}, "Live retired paths disappeared from load ownership")
        scheduler.connection_closed(first)
        self.assertEqual(scheduler.load_snapshot(), {})

    def test_unknown_scheduling_strategy_is_rejected(self):
        path = AdapterPath("Loopback", 1, "127.0.0.1", "127.0.0.1")
        with self.assertRaisesRegex(ValueError, "strategy"):
            PathScheduler([path], strategy="not-a-strategy")

    def test_accepts_single_link_but_requires_an_initial_path(self):
        path = AdapterPath("Ethernet", 18, "192.0.2.10", "192.0.2.1")
        try:
            scheduler = PathScheduler([path])
        except ValueError as exc:
            self.fail(f"Single-link degraded routing is missing: {exc}")
        self.assertEqual(scheduler.ordered_paths("same.example"), (path,))
        with self.assertRaisesRegex(ValueError, "at least one usable"):
            PathScheduler([])


class ProxyIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.http_origin = TestServer(("127.0.0.1", 0), HTTPOrigin)
        cls.echo_origin = TestServer(("127.0.0.1", 0), EchoOrigin)
        cls.origin_threads = [
            threading.Thread(target=server.serve_forever, daemon=True)
            for server in (cls.http_origin, cls.echo_origin)
        ]
        for thread in cls.origin_threads:
            thread.start()

    @classmethod
    def tearDownClass(cls):
        for server in (cls.http_origin, cls.echo_origin):
            server.shutdown()
            server.server_close()

    def setUp(self):
        loopback = AdapterPath("loopback test", 1, "127.0.0.1", "127.0.0.1")
        self.engine = LocalProxyEngine(
            [loopback, loopback],
            http_address=("127.0.0.1", 0),
            socks_address=("127.0.0.1", 0),
        )
        self.engine.start()
        self.http_address, self.socks_address = self.engine.addresses

    def tearDown(self):
        self.engine.stop()

    def test_real_ipv6_outbound_uses_the_adapter_source_address(self):
        class IPv6Server(TestServer):
            address_family = socket.AF_INET6
        server = IPv6Server(("::1", 0), EchoOrigin)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        path = AdapterPath("IPv6 loopback", 1, ipv6_address="::1", ipv6_gateway="::1", ipv6_interface_index=1)
        try:
            try:
                outbound = proxy_engine._open_on_path(path, "::1", server.server_address[1])
            except OSError as exc:
                self.fail(f"IPv6-bound outbound is missing: {exc}")
            with outbound:
                self.assertEqual(outbound.getsockname()[0], "::1")
                outbound.settimeout(3)
                outbound.sendall(b"ipv6-source-binding")
                outbound.shutdown(socket.SHUT_WR)
                self.assertEqual(outbound.recv(64), b"ipv6-source-binding")
        finally:
            server.shutdown()
            server.server_close()
            thread.join(2)

    def test_http_connect_supports_bracketed_ipv6_destination(self):
        class IPv6Server(TestServer):
            address_family = socket.AF_INET6
        server = IPv6Server(("::1", 0), EchoOrigin)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        path = AdapterPath("IPv6 loopback", 1, ipv6_address="::1", ipv6_gateway="::1", ipv6_interface_index=1)
        self.engine.scheduler.update_paths([path])
        try:
            with socket.create_connection(self.http_address, timeout=5) as client:
                client.settimeout(3)
                client.sendall(f"CONNECT [::1]:{server.server_address[1]} HTTP/1.1\r\nHost: [::1]\r\n\r\n".encode())
                response = read_until(client, b"\r\n\r\n")
                self.assertIn(b"200 Connection established", response)
                client.sendall(b"ipv6-connect")
                client.shutdown(socket.SHUT_WR)
                self.assertEqual(client.recv(64), b"ipv6-connect")
        finally:
            server.shutdown()
            server.server_close()
            thread.join(2)

    def test_http_forwarding_supports_ipv6_literals(self):
        class IPv6Server(TestServer):
            address_family = socket.AF_INET6
        server = IPv6Server(("::1", 0), HTTPOrigin)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.engine.update_paths([AdapterPath("IPv6 loopback", 1, ipv6_address="::1", ipv6_gateway="::1", ipv6_interface_index=1)])
        try:
            with socket.create_connection(self.http_address, timeout=5) as client:
                client.settimeout(3)
                client.sendall(f"GET http://[::1]:{server.server_address[1]}/ HTTP/1.1\r\nHost: [::1]\r\n\r\n".encode())
                response = bytearray()
                while True:
                    chunk = client.recv(1024)
                    if not chunk:
                        break
                    response.extend(chunk)
                self.assertIn(b"200 OK", response, "HTTP forwarding rejected a valid IPv6 literal")
                self.assertTrue(response.endswith(b"OK"))
        finally:
            server.shutdown(); server.server_close(); thread.join(2)

    def test_adapter_diagnostic_header_is_ascii_and_cannot_inject_headers(self):
        name = "Wi-Fi " + chr(0x1F6F0) + "\r\nInjected: yes"
        self.engine.update_paths([AdapterPath(name, 1, "127.0.0.1", "127.0.0.1")])
        with socket.create_connection(self.http_address, timeout=5) as client:
            client.settimeout(3)
            port = self.echo_origin.server_address[1]
            client.sendall(f"CONNECT 127.0.0.1:{port} HTTP/1.1\r\nHost: test\r\n\r\n".encode())
            response = read_until(client, b"\r\n\r\n")
            self.assertIn(b"200 Connection established", response, "Unicode adapter labels broke a valid CONNECT")
            self.assertNotIn(b"\r\nInjected:", response)
            response.decode("ascii")
            client.shutdown(socket.SHUT_WR)
            self.assertEqual(client.recv(1), b"")

    def test_real_parallel_tcp_connections_rotate_source_ips_for_one_host(self):
        class SourceOrigin(socketserver.BaseRequestHandler):
            def handle(self):
                self.request.recv(4096)
                body = self.client_address[0].encode("ascii")
                self.request.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: " + str(len(body)).encode() + b"\r\nConnection: close\r\n\r\n" + body)
        server = TestServer(("127.0.0.1", 0), SourceOrigin)
        thread = threading.Thread(target=server.serve_forever, daemon=True); thread.start()
        self.engine.update_paths([
            AdapterPath("Source A", 1, "127.0.0.2", "127.0.0.1"),
            AdapterPath("Source B", 1, "127.0.0.3", "127.0.0.1"),
        ])
        observed = []
        try:
            for _ in range(4):
                with socket.create_connection(self.http_address, timeout=3) as client:
                    client.settimeout(3)
                    client.sendall(f"GET http://127.0.0.1:{server.server_address[1]}/ HTTP/1.1\r\nHost: same-host\r\n\r\n".encode())
                    response = bytearray()
                    while True:
                        chunk = client.recv(1024)
                        if not chunk:
                            break
                        response.extend(chunk)
                    self.assertIn(b"200 OK", response)
                    observed.append(bytes(response).split(b"\r\n\r\n", 1)[1].decode())
            self.assertEqual(observed, ["127.0.0.2", "127.0.0.3", "127.0.0.2", "127.0.0.3"])
        finally:
            server.shutdown(); server.server_close(); thread.join(2)

    def test_http_explicit_zero_port_is_rejected_before_dial(self):
        from unittest.mock import patch
        with patch.object(proxy_engine, "_connect_any", side_effect=OSError("unexpected dial")) as dial:
            for authority in ("localhost:0", "127.0.0.1:0", "[::1]:0"):
                with self.subTest(authority=authority):
                    with socket.create_connection(self.http_address, timeout=2) as client:
                        client.settimeout(2)
                        client.sendall(f"GET http://{authority}/ HTTP/1.1\r\nHost: {authority}\r\n\r\n".encode())
                        response = read_until(client, b"\r\n\r\n")
                        self.assertNotIn(b"200 OK", response)
                    self.assertFalse(dial.called, "Explicit :0 was silently replaced by port 80")

    def test_http_forwarding(self):
        with socket.create_connection(self.http_address, timeout=5) as client:
            client.settimeout(5)
            port = self.http_origin.server_address[1]
            client.sendall(
                f"GET http://127.0.0.1:{port}/test?q=1 HTTP/1.1\r\n"
                "Host: 127.0.0.1\r\n\r\n".encode("ascii")
            )
            response = read_until(client, b"\r\n\r\n")
            self.assertIn(b"200 OK", response)
            response += client.recv(16)
            self.assertTrue(response.endswith(b"OK"), response)

    def test_complete_http_request_half_closed_before_dns_still_gets_response(self):
        from unittest.mock import patch
        release = threading.Event(); entered = threading.Event()
        actual = socket.getaddrinfo
        def gated(host, port, *args, **kwargs):
            entered.set()
            release.wait(2)
            return actual("127.0.0.1", port, *args, **kwargs)
        with socket.create_connection(self.http_address, timeout=3) as client:
            client.settimeout(3)
            with patch.object(socket, "getaddrinfo", side_effect=gated):
                port = self.http_origin.server_address[1]
                client.sendall(f"GET http://localhost:{port}/ HTTP/1.1\r\nHost: localhost\r\n\r\n".encode())
                client.shutdown(socket.SHUT_WR)
                self.assertTrue(entered.wait(1))
                time.sleep(.1)
                release.set()
                response = bytearray()
                while True:
                    chunk = client.recv(4096)
                    if not chunk:
                        break
                    response.extend(chunk)
            self.assertIn(b"200 OK", response, "TCP write-half-close was mistaken for full disconnect during DNS")
            self.assertTrue(response.endswith(b"OK"))

    def test_https_connect_relay_supports_client_half_close(self):
        with socket.create_connection(self.http_address, timeout=5) as client:
            client.settimeout(5)
            port = self.echo_origin.server_address[1]
            client.sendall(f"CONNECT 127.0.0.1:{port} HTTP/1.1\r\nHost: test\r\n\r\n".encode())
            response = read_until(client, b"\r\n\r\n")
            self.assertIn(b"200 Connection established", response)
            client.sendall(b"half-close-check")
            client.shutdown(socket.SHUT_WR)
            echoed = bytearray()
            while True:
                chunk = client.recv(4096)
                if not chunk:
                    break
                echoed.extend(chunk)
            self.assertEqual(bytes(echoed), b"half-close-check")

    def test_socks5_supports_ipv6_destinations(self):
        class IPv6Server(TestServer):
            address_family = socket.AF_INET6
        server = IPv6Server(("::1", 0), EchoOrigin)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        path = AdapterPath("IPv6 loopback", 1, ipv6_address="::1", ipv6_gateway="::1", ipv6_interface_index=1)
        self.engine.scheduler.update_paths([path])
        try:
            with socket.create_connection(self.socks_address, timeout=5) as client:
                client.settimeout(3)
                client.sendall(b"\x05\x01\x00")
                self.assertEqual(proxy_engine._SOCKS5Handler._recv_exact(client, 2), b"\x05\x00")
                client.sendall(b"\x05\x01\x00\x04" + socket.inet_pton(socket.AF_INET6, "::1") + struct.pack("!H", server.server_address[1]))
                reply = proxy_engine._SOCKS5Handler._recv_exact(client, 10)
                self.assertEqual(reply[:2], b"\x05\x00", reply)
                client.sendall(b"socks-ipv6")
                client.shutdown(socket.SHUT_WR)
                self.assertEqual(client.recv(64), b"socks-ipv6")
        finally:
            server.shutdown()
            server.server_close()
            thread.join(2)

    def test_socks5_udp_associate_dispatches_real_datagrams(self):
        class DatagramEcho(socketserver.BaseRequestHandler):
            def handle(self):
                data, udp = self.request
                udp.sendto(data, self.client_address)
        server = socketserver.ThreadingUDPServer(("127.0.0.1", 0), DatagramEcho)
        server.daemon_threads = True
        thread = threading.Thread(target=server.serve_forever, daemon=True); thread.start()
        try:
            with socket.create_connection(self.socks_address, timeout=5) as control, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
                control.settimeout(3); udp.settimeout(3); udp.bind(("127.0.0.1", 0))
                control.sendall(b"\x05\x01\x00")
                self.assertEqual(proxy_engine._SOCKS5Handler._recv_exact(control, 2), b"\x05\x00")
                control.sendall(b"\x05\x03\x00\x01" + b"\x00" * 6)
                reply = proxy_engine._SOCKS5Handler._recv_exact(control, 10)
                self.assertEqual(reply[:2], b"\x05\x00", "SOCKS5 UDP ASSOCIATE is not wired into the listener")
                relay = (socket.inet_ntoa(reply[4:8]), struct.unpack("!H", reply[8:10])[0])
                target = b"\x01" + socket.inet_aton(server.server_address[0]) + struct.pack("!H", server.server_address[1])
                udp.sendto(b"\x00\x00\x00" + target + b"public-udp-dispatch", relay)
                response, _ = udp.recvfrom(1024)
                self.assertEqual(response, b"\x00\x00\x00" + target + b"public-udp-dispatch")
        finally:
            server.shutdown(); server.server_close(); thread.join(2)

    def test_socks5_domain_tunnel(self):
        with socket.create_connection(self.socks_address, timeout=5) as client:
            client.settimeout(5)
            client.sendall(b"\x05\x01\x00")
            self.assertEqual(client.recv(2), b"\x05\x00")
            host = b"localhost"
            port = self.echo_origin.server_address[1]
            client.sendall(b"\x05\x01\x00\x03" + bytes([len(host)]) + host + struct.pack("!H", port))
            reply = read_until(client, b"\x00\x00\x00\x00\x00\x00")
            self.assertTrue(reply.startswith(b"\x05\x00"), reply)
            client.sendall(b"socks-check")
            client.shutdown(socket.SHUT_WR)
            echoed = bytearray()
            while True:
                chunk = client.recv(32)
                if not chunk:
                    break
                echoed.extend(chunk)
            self.assertEqual(bytes(echoed), b"socks-check")

    def test_telemetry_accounts_for_stream_payloads_and_connections(self):
        self.assertTrue(hasattr(self.engine, "telemetry_snapshot"), "Relay telemetry is missing")
        payload = b"telemetry-payload"
        with socket.create_connection(self.http_address, timeout=5) as client:
            client.settimeout(3)
            port = self.echo_origin.server_address[1]
            client.sendall(f"CONNECT 127.0.0.1:{port} HTTP/1.1\r\nHost: test\r\n\r\n".encode())
            self.assertIn(b"200 Connection established", read_until(client, b"\r\n\r\n"))
            self.assertEqual(self.engine.telemetry_snapshot()["active_connections"], 1)
            client.sendall(payload)
            client.shutdown(socket.SHUT_WR)
            echoed = bytearray()
            while True:
                chunk = client.recv(1024)
                if not chunk:
                    break
                echoed.extend(chunk)
            self.assertEqual(bytes(echoed), payload)
        deadline = time.monotonic() + 2
        while self.engine.telemetry_snapshot()["active_connections"] and time.monotonic() < deadline:
            time.sleep(0.01)
        stats = self.engine.telemetry_snapshot()
        self.assertEqual(stats["active_connections"], 0)
        self.assertEqual(stats["tx_bytes"], len(payload))
        self.assertEqual(stats["rx_bytes"], len(payload))
        self.assertEqual(stats["adapters"][1]["connections_opened"], 1)

    def test_live_pool_update_keeps_existing_tcp_stream_open(self):
        self.assertTrue(hasattr(self.engine, "update_paths"), "Engine live pool update is missing")
        with socket.create_connection(self.http_address, timeout=5) as client:
            client.settimeout(3)
            port = self.echo_origin.server_address[1]
            client.sendall(f"CONNECT 127.0.0.1:{port} HTTP/1.1\r\nHost: test\r\n\r\n".encode())
            self.assertIn(b"200 Connection established", read_until(client, b"\r\n\r\n"))
            self.engine.update_paths([])
            client.sendall(b"survives-pool-churn")
            client.shutdown(socket.SHUT_WR)
            self.assertEqual(client.recv(64), b"survives-pool-churn")
        self.engine.update_paths([AdapterPath("Recovered", 1, "127.0.0.1", "127.0.0.1")])
        self.assertEqual(len(self.engine.scheduler.ordered_paths("same.example")), 1)

    def test_pending_outbound_connect_is_tracked_and_closed_on_stop(self):
        from unittest.mock import Mock, patch
        path = AdapterPath("Loopback", 1, "127.0.0.1", "127.0.0.1")
        engine = LocalProxyEngine([path])
        connecting = threading.Event(); released = threading.Event()
        outbound = Mock()
        def wait_connect(address):
            connecting.set()
            released.wait(2)
        outbound.connect.side_effect = wait_connect
        outbound.close.side_effect = released.set
        outbound.shutdown.side_effect = lambda *_args: released.set()
        errors = []
        def connect():
            try:
                proxy_engine._connect_any(engine, "127.0.0.1", 1234)
            except OSError as exc:
                errors.append(str(exc))
        with patch.object(proxy_engine.socket, "socket", return_value=outbound):
            worker = threading.Thread(target=connect, daemon=True)
            worker.start()
            try:
                self.assertTrue(connecting.wait(1))
                self.assertIn(outbound, engine._active_sockets, "Pending outbound connect was not owned before completion")
                engine.stop()
                self.assertTrue(released.wait(0.2))
                worker.join(1)
                self.assertFalse(worker.is_alive())
                self.assertTrue(errors)
                self.assertEqual(engine.scheduler.load_snapshot(), {})
                self.assertFalse(engine._reservations)
            finally:
                engine.stop(); released.set(); worker.join(3)

    def test_failed_outbound_connection_is_recorded_for_its_adapter(self):
        from unittest.mock import patch
        path = AdapterPath("Loopback", 1, "127.0.0.1", "127.0.0.1")
        engine = LocalProxyEngine([path])
        self.assertTrue(hasattr(engine, "record_failure"), "Adapter connection diagnostics are missing")
        with patch.object(proxy_engine, "_open_on_path", side_effect=OSError("source binding rejected")):
            with self.assertRaises(OSError):
                proxy_engine._connect_any(engine, "127.0.0.1", 1234)
        row = engine.telemetry_snapshot()["adapters"][1]
        self.assertEqual(row["errors"], 1)
        self.assertIn("source binding rejected", row["last_error"])
        self.assertEqual(row["active_connections"], 0)
        self.assertEqual(engine.scheduler.load_snapshot(), {})
        self.assertFalse(engine._reservations)

    def test_stopping_closes_idle_client_and_listeners(self):
        client = socket.create_connection(self.http_address, timeout=5)
        client.settimeout(3)
        try:
            self.engine.stop()
            self.assertEqual(client.recv(1), b"")
            with self.assertRaises(OSError):
                socket.create_connection(self.http_address, timeout=0.5)
        finally:
            client.close()

    def test_engine_instance_cannot_be_restarted(self):
        self.engine.stop()
        with self.assertRaisesRegex(RuntimeError, "only be started once"):
            self.engine.start()


def test_tcp_policy_and_connector_share_one_dns_answer(monkeypatch):
    from routing_rules import BypassRules
    origin = TestServer(("127.0.0.1", 0), EchoOrigin)
    thread = threading.Thread(target=origin.serve_forever, daemon=True)
    thread.start()
    engine = LocalProxyEngine([AdapterPath("NIC", 18, "192.0.2.10")], bypass_rules=BypassRules())
    actual = socket.getaddrinfo
    calls = []
    def rebinding(host, port, *args, **kwargs):
        calls.append((host, port))
        assert len(calls) == 1, "connector re-resolved policy-validated hostname"
        return actual("127.0.0.1", port, *args, **kwargs)
    monkeypatch.setattr(socket, "getaddrinfo", rebinding)
    try:
        upstream, path = proxy_engine._connect_any(engine, "rebind.example", origin.server_address[1])
        with upstream:
            upstream.sendall(b"validated-answer")
            upstream.shutdown(socket.SHUT_WR)
            assert upstream.recv(64) == b"validated-answer"
        engine.untrack_socket(upstream)
        assert path.interface_index == 0
        assert calls == [("rebind.example", origin.server_address[1])]
    finally:
        engine.stop()
        origin.shutdown(); origin.server_close(); thread.join(2)


def test_wildcard_local_bypass_cannot_bind_external_destination():
    import pytest
    path = AdapterPath("Local bypass", 0, "0.0.0.0", ipv6_address="::")
    for family, destination in ((socket.AF_INET, ("192.0.2.1", 443)),
                                (socket.AF_INET6, ("2001:db8::1", 443, 0, 0))):
        with socket.socket(family, socket.SOCK_STREAM) as sock:
            with pytest.raises(OSError, match="loopback"):
                proxy_engine._bind_socket(sock, path, family, destination=destination)
            # Windows getsockname rejects unbound TCP sockets; a fresh bind proves
            # the guard failed before any wildcard bind occurred.
            sock.bind(("::1" if family == socket.AF_INET6 else "127.0.0.1", 0))
            assert sock.getsockname()[1] != 0


def test_stop_releases_tcp_client_slot_while_os_dns_is_still_blocked(monkeypatch):
    engine = LocalProxyEngine([AdapterPath("Local", 0, "127.0.0.1")],
                              http_address=("127.0.0.1", 0), socks_address=("127.0.0.1", 0))
    engine.start()
    client = socket.create_connection(engine.addresses[0], timeout=2)
    actual = socket.getaddrinfo
    entered, release, finished = threading.Event(), threading.Event(), threading.Event()
    def gated(host, port, *args, **kwargs):
        if host == "localhost":
            entered.set()
            release.wait(3)
        try:
            return actual(host, port, *args, **kwargs)
        finally:
            finished.set()
    monkeypatch.setattr(socket, "getaddrinfo", gated)
    slots = 0
    try:
        client.sendall(b"CONNECT localhost:1234 HTTP/1.1\r\nHost: localhost\r\n\r\n")
        assert entered.wait(1)
        engine.stop()
        deadline = time.monotonic() + 0.3
        while time.monotonic() < deadline:
            while engine.acquire_client_slot():
                slots += 1
            if slots == proxy_engine.MAX_CLIENTS:
                break
            time.sleep(0.01)
        assert slots == proxy_engine.MAX_CLIENTS, "DNS retained retired handler/client slot after Stop"
        assert not finished.is_set(), "test must observe cancellation before OS DNS completes"
        assert not engine._active_sockets
    finally:
        for _ in range(slots):
            engine.release_client_slot()
        engine.stop(); client.close(); release.set()
        assert finished.wait(1)
    assert not engine.scheduler.load_snapshot()


def _assert_dns_consumer_cancellation(monkeypatch, action):
    engine = LocalProxyEngine([AdapterPath("Local", 0, "127.0.0.1")],
                              http_address=("127.0.0.1", 0), socks_address=("127.0.0.1", 0))
    engine.start()
    client = socket.create_connection(engine.addresses[0], timeout=2)
    actual = socket.getaddrinfo
    entered, release, finished = threading.Event(), threading.Event(), threading.Event()
    dialled = []
    original_open = proxy_engine._open_on_path
    def observed_open(*args, **kwargs):
        dialled.append(args)
        return original_open(*args, **kwargs)
    def gated(host, port, *args, **kwargs):
        entered.set()
        release.wait(3)
        try:
            return actual("127.0.0.1", port, *args, **kwargs)
        finally:
            finished.set()
    monkeypatch.setattr(socket, "getaddrinfo", gated)
    monkeypatch.setattr(proxy_engine, "_open_on_path", observed_open)
    if action == "deadline":
        assert proxy_engine.RESOLUTION_TIMEOUT == 10.0
        monkeypatch.setattr(proxy_engine, "RESOLUTION_TIMEOUT", 0.15)
    slots = 0
    try:
        client.sendall(b"CONNECT localhost:1234 HTTP/1.1\r\nHost: localhost\r\n\r\n")
        assert entered.wait(1)
        if action == "disconnect":
            # RST is a full failed connection; orderly FIN permits a response.
            client.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("hh", 1, 0))
            client.close()
        deadline = time.monotonic() + 0.6
        while time.monotonic() < deadline:
            while engine.acquire_client_slot():
                slots += 1
            if slots == proxy_engine.MAX_CLIENTS:
                break
            time.sleep(0.01)
        assert slots == proxy_engine.MAX_CLIENTS, f"{action} retained DNS consumer/client slot"
        assert not finished.is_set()
        assert not engine._active_sockets
    finally:
        for _ in range(slots):
            engine.release_client_slot()
        engine.stop(); client.close(); release.set()
        assert finished.wait(1)
    assert not dialled, "late DNS result created an outbound socket"
    assert not engine.scheduler.load_snapshot()


def test_disconnect_abandons_tcp_dns_consumer_without_dialling(monkeypatch):
    _assert_dns_consumer_cancellation(monkeypatch, "disconnect")


def test_deadline_abandons_tcp_dns_consumer_without_dialling(monkeypatch):
    _assert_dns_consumer_cancellation(monkeypatch, "deadline")


def test_least_loaded_reserves_weighted_pending_real_tcp_dials(monkeypatch):
    from collections import Counter
    from queue import Queue
    first = AdapterPath("Fast alias", 0, "127.0.0.2", weight=3)
    second = AdapterPath("Slow alias", 0, "127.0.0.3", weight=1)
    engine = LocalProxyEngine([first, second], strategy="least_loaded")
    origin = TestServer(("127.0.0.1", 0), EchoOrigin)
    server_thread = threading.Thread(target=origin.serve_forever, daemon=True)
    server_thread.start()
    entered, release = Queue(), threading.Event()
    original_bind = proxy_engine._bind_socket
    results, errors = [], []
    def gated_bind(sock, path, family, **kwargs):
        original_bind(sock, path, family, **kwargs)
        entered.put(path)
        assert release.wait(3)
    monkeypatch.setattr(proxy_engine, "_bind_socket", gated_bind)
    def connect():
        try:
            results.append(proxy_engine._connect_any(engine, "127.0.0.1", origin.server_address[1]))
        except Exception as exc:
            errors.append(exc)
    workers = [threading.Thread(target=connect, daemon=True) for _ in range(8)]
    try:
        for worker in workers:
            worker.start()
        pending = [entered.get(timeout=2) for _ in workers]
        assert engine.telemetry_snapshot()["active_connections"] == 0
        assert Counter(pending) == {first: 6, second: 2}, "pending dials were absent from weighted least-load selection"
        assert engine.scheduler.load_snapshot() == {first: 6, second: 2}
        release.set()
        for worker in workers:
            worker.join(2)
            assert not worker.is_alive()
        assert not errors
        assert len(results) == 8
        assert engine.scheduler.load_snapshot() == {first: 6, second: 2}, "reservation-to-socket transfer double-counted load"
        assert engine.telemetry_snapshot()["active_connections"] == 8
        for upstream, path in results:
            with upstream:
                upstream.sendall(b"weighted-pending")
                upstream.shutdown(socket.SHUT_WR)
                assert upstream.recv(64) == b"weighted-pending"
                assert upstream.getsockname()[0] == path.ipv4_address
            engine.untrack_socket(upstream)
        assert engine.scheduler.load_snapshot() == {}
    finally:
        release.set(); engine.stop()
        for worker in workers:
            worker.join(3)
        origin.shutdown(); origin.server_close(); server_thread.join(2)


def test_tcp_dns_uses_the_same_four_global_daemons_as_udp(monkeypatch):
    from queue import Queue
    import bounded_resolver
    import udp_proxy
    pool = bounded_resolver.resolver_pool
    assert proxy_engine.resolver_pool is udp_proxy._resolver_pool is pool
    assert bounded_resolver.MAX_RESOLVER_WORKERS == 4
    assert bounded_resolver.MAX_RESOLVER_REQUESTS == 64
    engine = LocalProxyEngine([AdapterPath("Local", 0, "127.0.0.1")])
    actual = socket.getaddrinfo
    entered, finished, release = Queue(), Queue(), threading.Event()
    jobs, errors = [], []
    submit = pool.submit
    def observed_submit(operation):
        job = submit(operation)
        jobs.append(job)
        return job
    def gated(host, port, *args, **kwargs):
        entered.put(threading.current_thread())
        try:
            assert release.wait(3)
            return actual(host, port, *args, **kwargs)
        finally:
            finished.put(None)
    monkeypatch.setattr(pool, "submit", observed_submit)
    monkeypatch.setattr(socket, "getaddrinfo", gated)
    def connect():
        try:
            proxy_engine._connect_any(engine, "localhost", 1234)
        except OSError as exc:
            errors.append(str(exc))
    consumers = [threading.Thread(target=connect, daemon=True) for _ in range(8)]
    try:
        for worker in consumers:
            worker.start()
        dns_workers = [entered.get(timeout=1) for _ in range(4)]
        deadline = time.monotonic() + 1
        while len(jobs) < 8 and time.monotonic() < deadline:
            time.sleep(0.01)
        assert len(jobs) == 8 and all(job is not None for job in jobs)
        assert len(set(dns_workers)) == 4
        assert all(worker.daemon for worker in dns_workers)
        with pool.condition:
            assert len(pool.queue) == 4
        engine.stop()
        for worker in consumers:
            worker.join(0.3)
            assert not worker.is_alive(), "Stop retained TCP DNS consumer threads"
        assert len(errors) == 8
        assert all(job.cancelled and job.operation is None for job in jobs)
        with pool.condition:
            assert not pool.queue
        assert not engine._active_sockets
        assert not engine.scheduler.load_snapshot()
        assert engine.telemetry_snapshot()["active_connections"] == 0
    finally:
        engine.stop(); release.set()
        for _ in range(4):
            finished.get(timeout=1)
        for worker in consumers:
            worker.join(2)
    assert entered.empty(), "cancelled queued TCP DNS ran after Stop"


if __name__ == "__main__":
    unittest.main()
