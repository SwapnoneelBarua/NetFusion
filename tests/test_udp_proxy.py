"""SOCKS5 UDP integration tests; every payload traverses real local sockets."""
from __future__ import annotations

from contextlib import suppress
from importlib import import_module, util
from pathlib import Path
from queue import Empty, Queue
import socket
import struct
import subprocess
import sys
import threading
import time

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from proxy_engine import AdapterPath, LocalProxyEngine, PathScheduler  # noqa: E402


class EngineOwner(LocalProxyEngine):
    """Real engine plus read-only socket records for association fixtures."""
    def __init__(self, paths):
        super().__init__(paths, strategy="least_loaded")
        self.opened = []

    def track_socket(self, sock, path=None, **kwargs):
        accepted = super().track_socket(sock, path, **kwargs)
        if accepted:
            self.opened.append((sock, path, sock.getsockname()))
        return accepted

    def snapshot(self):
        with self._active_lock:
            return dict.fromkeys(self._active_sockets)

    def flow_openings(self):
        return [entry for entry in self.opened if entry[1] is not None]



class Owner:
    """Minimal engine contract with real scheduler/load/socket accounting."""

    def __init__(self, paths=None):
        self.scheduler = PathScheduler(paths or [AdapterPath("loopback", 0, "127.0.0.1")])
        self.stop_event = threading.Event()
        self.lock = threading.Lock()
        self.active = {}
        self.opened = []
        self.closed = []
        self.transfers = []
        self.failures = []

    def track_socket(self, sock, path=None):
        with self.lock:
            if self.stop_event.is_set():
                return False
            self.active[sock] = path
            self.opened.append((sock, path, sock.getsockname()))
            if path is not None:
                self.scheduler.connection_opened(path)
            return True

    def untrack_socket(self, sock):
        with self.lock:
            if sock not in self.active:
                return
            path = self.active.pop(sock)
            self.closed.append(sock)
            if path is not None:
                self.scheduler.connection_closed(path)

    def record_transfer(self, path, upload=0, download=0):
        with self.lock:
            self.transfers.append((path, upload, download))

    def record_failure(self, path, message=""):
        with self.lock:
            self.failures.append((path, message))

    def snapshot(self):
        with self.lock:
            return dict(self.active)

    def flow_openings(self):
        with self.lock:
            return [entry for entry in self.opened if entry[1] is not None]


class UDPOrigin:
    def __init__(self, family=socket.AF_INET, host=None, echo=True):
        host = host or ("::1" if family == socket.AF_INET6 else "127.0.0.1")
        self.socket = socket.socket(family, socket.SOCK_DGRAM)
        self.socket.bind((host, 0))
        self.socket.settimeout(0.05)
        self.address = self.socket.getsockname()
        self.received = Queue()
        self.stop = threading.Event()
        self.errors = []
        self.echo = echo
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()

    def _run(self):
        while not self.stop.is_set():
            try:
                payload, peer = self.socket.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError as exc:
                if not self.stop.is_set():
                    self.errors.append(exc)
                return
            self.received.put((payload, peer))
            if self.echo:
                with suppress(OSError):
                    self.socket.sendto(payload, peer)

    def close(self):
        self.stop.set()
        self.socket.close()
        self.thread.join(1)
        assert not self.thread.is_alive()
        assert not self.errors


def packet(host, port, payload=b"", atyp=None):
    if atyp is None:
        atyp = 4 if ":" in host else 1
    if atyp == 1:
        address = socket.inet_pton(socket.AF_INET, host)
    elif atyp == 4:
        address = socket.inet_pton(socket.AF_INET6, host)
    else:
        address = host.encode("idna")
        address = bytes([len(address)]) + address
    return b"\x00\x00\x00" + bytes([atyp]) + address + struct.pack("!H", port) + payload


def unpack_packet(data):
    assert data[:3] == b"\x00\x00\x00"
    if data[3] == 1:
        host = socket.inet_ntop(socket.AF_INET, data[4:8])
        end = 8
    else:
        assert data[3] == 4
        host = socket.inet_ntop(socket.AF_INET6, data[4:20])
        end = 20
    return host, struct.unpack("!H", data[end:end + 2])[0], data[end + 2:]


def recv_exact(sock, count):
    result = bytearray()
    while len(result) < count:
        chunk = sock.recv(count - len(result))
        assert chunk, "control connection closed before SOCKS reply"
        result.extend(chunk)
    return bytes(result)


def relay_function():
    assert util.find_spec("udp_proxy") is not None, "UDP ASSOCIATE module is missing"
    module = import_module("udp_proxy")
    function = getattr(module, "serve_udp_association", None)
    assert callable(function), "serve_udp_association is missing"
    return function


class Association:
    def __init__(self, function, owner=None, family=socket.AF_INET,
                 requested_host="0.0.0.0", requested_port=0):
        self.owner = owner or Owner()
        host = "::1" if family == socket.AF_INET6 else "127.0.0.1"
        self.udp = socket.socket(family, socket.SOCK_DGRAM)
        self.udp.bind((host, 0))
        self.udp.settimeout(1)
        listener = socket.socket(family, socket.SOCK_STREAM)
        listener.bind((host, 0))
        listener.listen(1)
        self.peer = socket.socket(family, socket.SOCK_STREAM)
        self.peer.settimeout(1)
        self.peer.connect(listener.getsockname())
        self.control, _ = listener.accept()
        listener.close()
        self.errors = []
        self.result = None
        if requested_port == "client":
            requested_port = self.udp.getsockname()[1]

        def run():
            try:
                self.result = function(self.owner, self.control, requested_host, requested_port)
            except BaseException as exc:
                self.errors.append(exc)

        self.thread = threading.Thread(target=run, daemon=True)
        self.thread.start()
        self.reply = None
        self.relay = None

    def read_reply(self):
        header = recv_exact(self.peer, 4)
        assert header[0] == 5 and header[2] == 0
        family, count = (socket.AF_INET, 4) if header[3] == 1 else (socket.AF_INET6, 16)
        address = socket.inet_ntop(family, recv_exact(self.peer, count))
        port = struct.unpack("!H", recv_exact(self.peer, 2))[0]
        self.reply = header[1]
        self.relay = (address, port)
        return self.reply

    def exchange(self, host, port, payload, atyp=None):
        self.udp.sendto(packet(host, port, payload, atyp), self.relay)
        data, sender = self.udp.recvfrom(65535)
        assert sender[:2] == self.relay
        return unpack_packet(data)

    def close(self):
        self.owner.stop_event.set()
        self.peer.close()
        self.thread.join(2)
        self.control.close()
        self.udp.close()
        assert not self.thread.is_alive(), "UDP association did not stop promptly"
        assert not self.errors, self.errors
        assert self.result is None
        assert not self.owner.snapshot(), "association leaked tracked data sockets"
        assert not self.owner.scheduler.load_snapshot(), "association leaked path loads"
        assert all(sock.fileno() == -1 for sock, _, _ in self.owner.opened)


@pytest.fixture
def origins():
    created = []

    def create(*args, **kwargs):
        origin = UDPOrigin(*args, **kwargs)
        created.append(origin)
        return origin

    yield create
    for origin in reversed(created):
        origin.close()


@pytest.fixture
def associations():
    created = []

    def create(*args, **kwargs):
        association = Association(relay_function(), *args, **kwargs)
        created.append(association)
        association.read_reply()
        return association

    yield create
    for association in reversed(created):
        association.close()


def test_ipv4_udp_echo_reports_the_real_origin_and_adapter_source(origins, associations):
    origin = origins()
    path = AdapterPath("IPv4 adapter", 0, "127.0.0.2")
    owner = Owner([path])
    association = associations(owner)
    assert association.reply == 0
    assert association.relay[0] == "127.0.0.1"
    assert association.relay[1] != 0
    assert association.exchange(*origin.address[:2], b"real-ipv4") == (
        *origin.address[:2], b"real-ipv4"
    )
    payload, source = origin.received.get(timeout=1)
    assert payload == b"real-ipv4"
    assert source[0] == "127.0.0.2"
    assert owner.flow_openings()[0][1] == path


def test_only_the_connected_udp_origin_can_supply_replies(origins, associations):
    origin = origins(echo=False)
    impostor = origins(echo=False)
    association = associations()
    association.udp.sendto(packet(*origin.address[:2], b"learn-peer"), association.relay)
    payload, source = origin.received.get(timeout=1)
    assert payload == b"learn-peer"
    impostor.socket.sendto(b"forged-reply", source)
    association.udp.settimeout(0.15)
    with pytest.raises(socket.timeout):
        association.udp.recvfrom(65535)
    origin.socket.sendto(b"real-reply", source)
    association.udp.settimeout(1)
    data, _ = association.udp.recvfrom(65535)
    assert unpack_packet(data) == (*origin.address[:2], b"real-reply")


def test_destination_flow_stays_on_its_adapter_after_pool_update(origins, associations):
    origin = origins()
    first = AdapterPath("first", 0, "127.0.0.2")
    second = AdapterPath("second", 0, "127.0.0.3")
    owner = Owner([first, second])
    association = associations(owner)
    assert association.exchange(*origin.address[:2], b"first")[2] == b"first"
    _, original_peer = origin.received.get(timeout=1)
    owner.scheduler.update_paths([second])
    assert association.exchange(*origin.address[:2], b"same-flow")[2] == b"same-flow"
    _, next_peer = origin.received.get(timeout=1)
    assert next_peer == original_peer, "healthy UDP flow migrated after a pool update"
    assert original_peer[0] == "127.0.0.2"
    assert len(owner.flow_openings()) == 1
    new_origin = origins()
    assert association.exchange(*new_origin.address[:2], b"new-flow")[2] == b"new-flow"
    _, new_peer = new_origin.received.get(timeout=1)
    assert new_peer[0] == "127.0.0.3"
    assert len(owner.flow_openings()) == 2


def test_ipv6_udp_echo_reports_ipv6_origin_and_bound_source(origins, associations):
    origin = origins(socket.AF_INET6)
    path = AdapterPath("IPv6 adapter", 0, ipv6_address="::1")
    owner = Owner([path])
    association = associations(owner)
    assert association.exchange(*origin.address[:2], b"real-ipv6") == (
        *origin.address[:2], b"real-ipv6"
    )
    payload, source = origin.received.get(timeout=1)
    assert payload == b"real-ipv6"
    assert source[0] == "::1"
    flow, recorded_path, local_address = owner.flow_openings()[0]
    assert flow.family == socket.AF_INET6
    assert recorded_path == path
    assert local_address[0] == "::1"


@pytest.mark.parametrize("family", [socket.AF_INET, socket.AF_INET6])
def test_domain_destination_resolves_once_per_sticky_flow(family, origins, associations, monkeypatch):
    origin = origins(family)
    path = AdapterPath("domain adapter", 0, "127.0.0.2") if family == socket.AF_INET else (
        AdapterPath("domain adapter", 0, ipv6_address="::1"))
    owner = Owner([path])
    association = associations(owner)
    actual_getaddrinfo = socket.getaddrinfo
    resolutions = []

    def counted_getaddrinfo(host, port, *args, **kwargs):
        if host == "localhost":
            resolutions.append((host, port, args, kwargs))
        return actual_getaddrinfo(host, port, *args, **kwargs)

    monkeypatch.setattr(socket, "getaddrinfo", counted_getaddrinfo)
    for payload in (b"domain-one", b"domain-two"):
        assert association.exchange("localhost", origin.address[1], payload, atyp=3) == (
            *origin.address[:2], payload)
    first = origin.received.get(timeout=1)[1]
    second = origin.received.get(timeout=1)[1]
    assert first == second
    assert first[0] == ("127.0.0.2" if family == socket.AF_INET else "::1")
    assert len(resolutions) == 1
    assert resolutions[0][2][:2] == (socket.AF_UNSPEC, socket.SOCK_DGRAM)


def test_tcp_control_eof_closes_all_data_sockets_and_releases_load(origins, associations):
    origin = origins()
    association = associations()
    assert association.exchange(*origin.address[:2], b"before-eof")[2] == b"before-eof"
    assert len(association.owner.snapshot()) == 2
    association.peer.shutdown(socket.SHUT_WR)
    association.thread.join(0.6)
    assert not association.thread.is_alive(), "UDP survived TCP control EOF"
    assert not association.owner.stop_event.is_set()
    assert not association.owner.snapshot()
    assert not association.owner.scheduler.load_snapshot()
    assert all(sock.fileno() == -1 for sock, _, _ in association.owner.opened)
    assert association.control.fileno() != -1, "caller owns the TCP control socket"


@pytest.mark.parametrize("impostor_host", ["127.0.0.1", "127.0.0.2"])
def test_explicit_client_endpoint_rejects_other_local_clients(impostor_host, origins, associations):
    origin = origins()
    association = associations(requested_port="client")
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as impostor:
        impostor.bind((impostor_host, 0))
        impostor.settimeout(0.15)
        impostor.sendto(packet(*origin.address[:2], b"other-client"), association.relay)
        with pytest.raises(socket.timeout):
            impostor.recvfrom(65535)
    assert origin.received.empty()
    assert association.exchange(*origin.address[:2], b"authorized")[2] == b"authorized"
    assert origin.received.get(timeout=1)[0] == b"authorized"


@pytest.mark.parametrize("wildcard", ["0.0.0.0", "::"])
def test_zero_requested_port_learns_one_local_udp_client(wildcard, origins, associations):
    origin = origins()
    association = associations(requested_host=wildcard)
    assert association.exchange(*origin.address[:2], b"learn")[2] == b"learn"
    assert origin.received.get(timeout=1)[0] == b"learn"
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as impostor:
        impostor.bind(("127.0.0.1", 0))
        impostor.sendto(packet(*origin.address[:2], b"wrong-port"), association.relay)
        with pytest.raises(Empty):
            origin.received.get(timeout=0.15)
    assert association.exchange(*origin.address[:2], b"still-authorized")[2] == b"still-authorized"


@pytest.mark.parametrize("fault", [
    "fragment", "final-fragment", "reserved-first", "reserved-second", "unknown-atyp",
    "short-ipv4", "short-ipv6", "short-domain", "empty-domain", "bad-idna", "nul-domain",
    "zero-destination-port",
])
def test_invalid_udp_headers_do_not_claim_the_local_client_port(fault, origins, associations):
    origin = origins()
    association = associations()
    valid = packet(*origin.address[:2], b"bad-payload")
    invalid = {
        "fragment": valid[:2] + b"\x01" + valid[3:],
        "final-fragment": valid[:2] + b"\x80" + valid[3:],
        "reserved-first": b"\x01" + valid[1:],
        "reserved-second": b"\x00\x01" + valid[2:],
        "unknown-atyp": valid[:3] + b"\x02" + valid[4:],
        "short-ipv4": valid[:9],
        "short-ipv6": b"\x00\x00\x00\x04" + b"\x00" * 17,
        "short-domain": b"\x00\x00\x00\x03\x09localhost\x00",
        "empty-domain": b"\x00\x00\x00\x03\x00\x00\x35",
        "bad-idna": b"\x00\x00\x00\x03\x01\xff\x00\x35",
        "nul-domain": packet("localhost\x00suffix", origin.address[1], b"bad", atyp=3),
        "zero-destination-port": packet(origin.address[0], 0, b"bad"),
    }[fault]
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as invalid_client:
        invalid_client.bind(("127.0.0.1", 0))
        invalid_client.settimeout(0.1)
        invalid_client.sendto(invalid, association.relay)
        with pytest.raises(socket.timeout):
            invalid_client.recvfrom(65535)
    assert origin.received.empty()
    assert not association.owner.flow_openings()
    assert association.exchange(*origin.address[:2], b"valid-after-bad")[2] == b"valid-after-bad"


def test_ipv6_control_association_advertises_a_real_ipv6_loopback_relay(origins, associations):
    origin = origins(socket.AF_INET6)
    owner = Owner([AdapterPath("v6", 0, ipv6_address="::1")])
    association = associations(owner, family=socket.AF_INET6, requested_host="::", requested_port="client")
    assert association.reply == 0
    assert association.relay[0] == "::1"
    assert association.relay[1] > 0
    assert association.exchange(*origin.address[:2], b"ipv6-client") == (
        *origin.address[:2], b"ipv6-client")


@pytest.mark.parametrize("routed", [True, False])
def test_new_udp_flows_use_the_owner_destination_policy(routed, origins, associations):
    origin = origins()
    pooled = AdapterPath("pooled", 0, "127.0.0.2")
    primary = AdapterPath("bypass primary", 0, "127.0.0.3")
    owner = Owner([pooled])
    policy_calls = []

    def paths_for_destination(host, control):
        policy_calls.append((host, control))
        return (primary,) if routed else ()

    owner.paths_for_destination = paths_for_destination
    association = associations(owner)
    if routed:
        for payload in (b"bypass-one", b"bypass-two"):
            assert association.exchange(*origin.address[:2], payload)[2] == payload
            assert origin.received.get(timeout=1)[1][0] == "127.0.0.3"
    else:
        association.udp.sendto(packet(*origin.address[:2], b"no-path"), association.relay)
        association.udp.settimeout(0.15)
        with pytest.raises(socket.timeout):
            association.udp.recvfrom(65535)
        assert origin.received.empty()
        assert not owner.flow_openings()
    assert policy_calls == [(origin.address[0], association.control)]


@pytest.mark.parametrize("host, port", [
    ("127.0.0.2", 0), ("::1", 0), ("192.0.2.1", 0),
    ("", 0), ("invalid host", 0), ("localhost\x00evil", 0),
    ("0.0.0.0", -1), ("0.0.0.0", 65536), ("0.0.0.0", "0"),
])
def test_invalid_or_mismatched_association_endpoint_gets_failure(host, port, associations):
    association = associations(requested_host=host, requested_port=port)
    assert association.reply != 0
    assert association.relay[1] == 0
    association.thread.join(0.3)
    assert not association.thread.is_alive()
    assert not association.owner.opened


def test_association_flow_limit_drops_only_new_destinations(origins, associations, monkeypatch):
    module = import_module("udp_proxy")
    monkeypatch.setattr(module, "MAX_FLOWS", 2, raising=False)
    first, second, excess = origins(), origins(), origins()
    association = associations()
    for origin in (first, second):
        assert association.exchange(*origin.address[:2], b"admitted")[2] == b"admitted"
    association.udp.sendto(packet(*excess.address[:2], b"over-limit"), association.relay)
    association.udp.settimeout(0.15)
    with pytest.raises(socket.timeout):
        association.udp.recvfrom(65535)
    assert excess.received.empty()
    assert len(association.owner.snapshot()) == 3
    assert len(association.owner.flow_openings()) == 2
    association.udp.settimeout(1)
    assert association.exchange(*first.address[:2], b"existing-flow")[2] == b"existing-flow"


def test_idle_expiry_releases_a_flow_then_reschedules_its_next_packet(origins, associations, monkeypatch):
    module = import_module("udp_proxy")
    monkeypatch.setattr(module, "FLOW_IDLE_TIMEOUT", 0.15, raising=False)
    origin = origins()
    first = AdapterPath("first", 0, "127.0.0.2")
    second = AdapterPath("second", 0, "127.0.0.3")
    owner = Owner([first, second])
    association = associations(owner)
    assert association.exchange(*origin.address[:2], b"initial")[2] == b"initial"
    initial_peer = origin.received.get(timeout=1)[1]
    original_socket = owner.flow_openings()[0][0]
    owner.scheduler.update_paths([second])
    deadline = time.monotonic() + 0.7
    while len(owner.snapshot()) > 1 and time.monotonic() < deadline:
        time.sleep(0.01)
    assert len(owner.snapshot()) == 1, "idle UDP flow was not reclaimed"
    assert original_socket.fileno() == -1
    assert not owner.scheduler.load_snapshot()
    assert association.exchange(*origin.address[:2], b"after-idle")[2] == b"after-idle"
    replacement_peer = origin.received.get(timeout=1)[1]
    assert replacement_peer[0] == "127.0.0.3"
    assert replacement_peer != initial_peer
    assert len(owner.flow_openings()) == 2


@pytest.mark.parametrize("family", [socket.AF_INET, socket.AF_INET6])
@pytest.mark.parametrize("payload", [b"", b"accounted-payload", bytes(range(256)) * 200],
                         ids=["empty", "small", "large"])
def test_udp_telemetry_counts_payload_bytes_not_socks_headers(family, payload, origins, associations):
    origin = origins(family)
    path = AdapterPath("accounted", 0, "127.0.0.2", ipv6_address="::1")
    owner = Owner([path])
    association = associations(owner)
    assert association.exchange(*origin.address[:2], payload) == (*origin.address[:2], payload)
    assert origin.received.get(timeout=1)[0] == payload
    assert owner.transfers == [(path, len(payload), 0), (path, 0, len(payload))]


def test_oversized_local_datagram_is_dropped_without_killing_association(origins, associations, monkeypatch):
    module = import_module("udp_proxy")
    assert module.MAX_DATAGRAM_SIZE == 65535
    monkeypatch.setattr(module, "MAX_DATAGRAM_SIZE", 64)
    origin = origins()
    association = associations()
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as invalid_client:
        invalid_client.bind(("127.0.0.1", 0))
        invalid_client.settimeout(0.1)
        invalid_client.sendto(packet(*origin.address[:2], b"x" * 80), association.relay)
        with pytest.raises(socket.timeout):
            invalid_client.recvfrom(65535)
    assert origin.received.empty()
    assert association.thread.is_alive(), "oversized datagram terminated the association"
    assert not association.owner.flow_openings()
    assert association.exchange(*origin.address[:2], b"small")[2] == b"small"


@pytest.mark.parametrize("family", [socket.AF_INET, socket.AF_INET6])
def test_udp_reply_limit_includes_the_ipv4_or_ipv6_socks_header(family, origins, associations, monkeypatch):
    monkeypatch.setattr(import_module("udp_proxy"), "MAX_DATAGRAM_SIZE", 64)
    origin = origins(family, echo=False)
    owner = Owner([AdapterPath("bounded", 0, "127.0.0.1", ipv6_address="::1")])
    association = associations(owner)
    association.udp.sendto(packet(*origin.address[:2], b"request"), association.relay)
    source = origin.received.get(timeout=1)[1]
    too_large = b"x" * (64 - len(packet(*origin.address[:2])) + 1)
    origin.socket.sendto(too_large, source)
    association.udp.settimeout(0.1)
    with pytest.raises(socket.timeout):
        association.udp.recvfrom(65535)
    assert association.thread.is_alive()
    origin.socket.sendto(b"fits", source)
    association.udp.settimeout(1)
    assert unpack_packet(association.udp.recvfrom(65535)[0]) == (*origin.address[:2], b"fits")


@pytest.mark.parametrize("rejection", ["already-stopped", "relay-rejected"])
def test_rejected_relay_setup_sends_failure_and_cleans_up(rejection, associations):
    class RejectingOwner(Owner):
        def track_socket(self, sock, path=None):
            sock.close()  # Real engine may close a rejected socket itself.
            return False

    owner = Owner() if rejection == "already-stopped" else RejectingOwner()
    if rejection == "already-stopped":
        owner.stop_event.set()
    association = associations(owner)
    assert association.reply != 0
    assert association.relay[1] == 0
    association.thread.join(0.3)
    assert not association.thread.is_alive()
    assert not association.errors
    assert not owner.snapshot()


def test_shutdown_during_flow_tracking_never_sends_a_second_socks_reply(origins, associations):
    class StoppingOwner(Owner):
        def track_socket(self, sock, path=None):
            accepted = super().track_socket(sock, path)
            if path is not None:
                self.stop_event.set()
                for active in self.snapshot():
                    active.close()
            return accepted

    owner = StoppingOwner()
    origin = origins()
    association = associations(owner)
    assert association.reply == 0
    association.udp.sendto(packet(*origin.address[:2], b"shutdown-race"), association.relay)
    association.thread.join(0.6)
    assert not association.thread.is_alive()
    assert not association.errors
    assert not owner.snapshot()
    association.peer.settimeout(0.1)
    with pytest.raises(socket.timeout):
        association.peer.recv(10)


@pytest.mark.parametrize("family", [socket.AF_INET, socket.AF_INET6])
def test_new_flow_falls_back_after_real_source_bind_failure(family, origins, associations, monkeypatch):
    origin = origins(family)
    if family == socket.AF_INET:
        unavailable = AdapterPath("unavailable", 0, "192.0.2.222")
        available = AdapterPath("available", 0, "127.0.0.2")
    else:
        unavailable = AdapterPath("unavailable", 0, ipv6_address="2001:db8::222")
        available = AdapterPath("available", 0, ipv6_address="::1")
    owner = Owner([unavailable, available])
    association = associations(owner)
    actual_getaddrinfo = socket.getaddrinfo
    calls = []

    def counted(host, port, *args, **kwargs):
        calls.append((host, port))
        return actual_getaddrinfo(host, port, *args, **kwargs)

    monkeypatch.setattr(socket, "getaddrinfo", counted)
    assert association.exchange("localhost", origin.address[1], b"fallback", atyp=3) == (
        *origin.address[:2], b"fallback")
    assert owner.flow_openings()[0][1] == available
    assert owner.failures and owner.failures[0][0] == unavailable
    assert owner.failures[0][1]
    assert calls == [("localhost", origin.address[1])]


@pytest.mark.parametrize("shutdown", ["tcp-eof", "engine-stop"])
@pytest.mark.parametrize("blocking_stage", ["dns", "destination-policy"])
def test_pending_real_dns_does_not_delay_association_shutdown(
        shutdown, blocking_stage, origins, associations, monkeypatch):
    origin = origins(echo=False)
    association = associations()
    actual_getaddrinfo = socket.getaddrinfo
    entered, release, finished = threading.Event(), threading.Event(), threading.Event()

    def gated_real_dns(host, port, *args, **kwargs):
        try:
            if host == "localhost":
                entered.set()
                release.wait(2)
            return actual_getaddrinfo(host, port, *args, **kwargs)
        finally:
            finished.set()

    def gated_policy(host, control):
        try:
            entered.set()
            release.wait(2)
            return association.owner.scheduler.ordered_paths(host)
        finally:
            finished.set()

    if blocking_stage == "dns":
        monkeypatch.setattr(socket, "getaddrinfo", gated_real_dns)
    else:
        association.owner.paths_for_destination = gated_policy
    try:
        association.udp.sendto(packet("localhost", origin.address[1], b"pending", atyp=3), association.relay)
        assert entered.wait(1)
        if shutdown == "tcp-eof":
            association.peer.shutdown(socket.SHUT_WR)
        else:
            association.owner.stop_event.set()
        association.thread.join(0.3)
        assert not association.thread.is_alive(), "blocking DNS/policy delayed association shutdown"
        assert not association.owner.snapshot()
        assert origin.received.empty(), "pending lookup sent data after shutdown"
    finally:
        release.set()
        assert finished.wait(1)
    with pytest.raises(Empty):
        origin.received.get(timeout=0.15)
    assert not association.owner.flow_openings(), "late resolution opened an orphan UDP socket"


def test_dns_workers_are_global_bounded_daemons_and_cancel_queued_consumers(
        origins, associations, monkeypatch):
    module = import_module("udp_proxy")
    origin = origins(echo=False)
    actual_getaddrinfo = socket.getaddrinfo
    release = threading.Event()
    entered = Queue()
    finished = Queue()
    jobs = []
    submit = module._resolver_pool.submit

    def observed_submit(operation):
        job = submit(operation)
        jobs.append(job)
        return job

    def gated_dns(host, port, *args, **kwargs):
        entered.put(threading.current_thread())
        try:
            release.wait(3)
            return actual_getaddrinfo(host, port, *args, **kwargs)
        finally:
            finished.put(None)

    monkeypatch.setattr(module._resolver_pool, "submit", observed_submit)
    monkeypatch.setattr(socket, "getaddrinfo", gated_dns)
    clients = [associations() for _ in range(8)]
    try:
        workers = []
        for client in clients[:4]:
            client.udp.sendto(packet("localhost", origin.address[1], b"queued", atyp=3), client.relay)
            workers.append(entered.get(timeout=1))
        assert module.MAX_RESOLVER_WORKERS == 4
        assert module.MAX_RESOLVER_REQUESTS == 64
        monkeypatch.setattr(import_module("bounded_resolver"), "MAX_RESOLVER_REQUESTS", 2)
        for client in clients[4:]:
            client.udp.sendto(packet("localhost", origin.address[1], b"queued", atyp=3), client.relay)
        deadline = time.monotonic() + 1
        while len(jobs) < len(clients) and time.monotonic() < deadline:
            time.sleep(0.01)
        assert len(jobs) == len(clients)
        assert sum(job is None for job in jobs) == 2, "global queue did not reject overflow"
        with pytest.raises(Empty):
            entered.get(timeout=0.15)
        assert len(set(workers)) == 4
        assert all(worker.daemon for worker in workers)
        assert all(worker not in [client.thread for client in clients] for worker in workers)
        for client in clients:
            client.peer.shutdown(socket.SHUT_WR)
        for client in clients:
            client.thread.join(0.3)
            assert not client.thread.is_alive()
            assert not client.owner.snapshot()
        assert all(job.cancelled and job.operation is None for job in jobs if job is not None)
        with module._resolver_pool.condition:
            assert not module._resolver_pool.queue, "cancelled requests retained queue capacity"
    finally:
        release.set()
        for _ in range(4):
            finished.get(timeout=1)
    with pytest.raises(Empty):
        origin.received.get(timeout=0.15)
    assert entered.empty(), "queued DNS started after its consumer was cancelled"
    assert all(not client.owner.flow_openings() for client in clients)


@pytest.mark.parametrize("limit", ["datagrams", "bytes", "pending-flows"])
def test_pending_dns_buffers_are_bounded_without_delaying_existing_flows(
        limit, origins, associations, monkeypatch):
    module = import_module("udp_proxy")
    established, pending_origin, excess = origins(), origins(), origins(echo=False)
    association = associations()
    assert association.exchange(*established.address[:2], b"established")[2] == b"established"
    established.received.get(timeout=1)
    actual_getaddrinfo = socket.getaddrinfo
    entered, release, finished = threading.Event(), threading.Event(), threading.Event()
    resolutions = []
    payloads = [bytes([number]) * 4 for number in range(5)]
    if limit == "datagrams":
        monkeypatch.setattr(module, "MAX_PENDING_DATAGRAMS", 2)
        allowed = payloads[:2]
    elif limit == "bytes":
        monkeypatch.setattr(module, "MAX_PENDING_BYTES", 8)
        allowed = payloads[:2]
    else:
        monkeypatch.setattr(module, "MAX_PENDING_FLOWS", 1)
        allowed = payloads

    def gated_dns(host, port, *args, **kwargs):
        try:
            if host == "localhost":
                resolutions.append(port)
                entered.set()
                release.wait(3)
            return actual_getaddrinfo(host, port, *args, **kwargs)
        finally:
            finished.set()

    monkeypatch.setattr(socket, "getaddrinfo", gated_dns)
    try:
        association.udp.sendto(packet("localhost", pending_origin.address[1], payloads[0], atyp=3),
                               association.relay)
        assert entered.wait(1)
        for payload in payloads[1:]:
            association.udp.sendto(packet("localhost", pending_origin.address[1], payload, atyp=3),
                                   association.relay)
        if limit != "datagrams":
            association.udp.sendto(packet("localhost", excess.address[1], b"excess", atyp=3), association.relay)
        assert association.exchange(*established.address[:2], b"still-live")[2] == b"still-live"
        assert established.received.get(timeout=1)[0] == b"still-live"
        assert resolutions == [pending_origin.address[1]]
        assert len(association.owner.flow_openings()) == 1
    finally:
        release.set()
        assert finished.wait(1)
    replies = [unpack_packet(association.udp.recvfrom(65535)[0])[2] for _ in allowed]
    assert replies == allowed
    assert [pending_origin.received.get(timeout=1)[0] for _ in allowed] == allowed
    with pytest.raises(Empty):
        pending_origin.received.get(timeout=0.15)
    assert excess.received.empty()
    assert resolutions == [pending_origin.address[1]]
    assert association.exchange("localhost", pending_origin.address[1], b"sticky", atyp=3)[2] == b"sticky"
    assert resolutions == [pending_origin.address[1]]


def test_expired_dns_consumer_discards_late_result_and_releases_capacity(
        origins, associations, monkeypatch):
    module = import_module("udp_proxy")
    monkeypatch.setattr(module, "FLOW_IDLE_TIMEOUT", 0.15)
    monkeypatch.setattr(module, "MAX_PENDING_FLOWS", 1)
    origin = origins(echo=False)
    association = associations()
    actual_getaddrinfo = socket.getaddrinfo
    entered, release, finished = threading.Event(), threading.Event(), threading.Event()
    submitted = Queue()
    submit = module._resolver_pool.submit

    def observed_submit(operation):
        job = submit(operation)
        submitted.put(job)
        return job

    def gated_dns(host, port, *args, **kwargs):
        try:
            if host == "localhost":
                entered.set()
                release.wait(3)
            return actual_getaddrinfo(host, port, *args, **kwargs)
        finally:
            if host == "localhost":
                finished.set()

    monkeypatch.setattr(module._resolver_pool, "submit", observed_submit)
    monkeypatch.setattr(socket, "getaddrinfo", gated_dns)
    try:
        association.udp.sendto(packet("localhost", origin.address[1], b"expired", atyp=3), association.relay)
        assert entered.wait(1)
        job = submitted.get(timeout=1)
        deadline = time.monotonic() + 0.8
        while not job.cancelled and time.monotonic() < deadline:
            time.sleep(0.01)
        assert job.cancelled, "idle DNS consumer was not reclaimed"
        assert len(association.owner.snapshot()) == 1
        assert not association.owner.flow_openings()
        # A new numeric flow works while the abandoned DNS worker is still blocked.
        association.udp.sendto(packet(*origin.address[:2], b"replacement"), association.relay)
        assert origin.received.get(timeout=1)[0] == b"replacement"
    finally:
        release.set()
        assert finished.wait(1)
    with pytest.raises(Empty):
        origin.received.get(timeout=0.15)
    assert len(association.owner.flow_openings()) == 1


def test_udp_stale_bypass_plan_failure_keeps_established_flow_alive(origins, associations):
    from proxy_engine import FlowPlan
    first = AdapterPath("Captured primary", 0, "127.0.0.2")
    second = AdapterPath("Remaining NIC", 0, "127.0.0.3")
    owner = EngineOwner([first, second])
    established, rejected = origins(), origins()
    association = associations(owner)
    assert association.exchange(*established.address[:2], b"established")[2] == b"established"
    original_peer = established.received.get(timeout=1)[1]
    plan = FlowPlan((first,), tuple(socket.getaddrinfo(*rejected.address[:2],
                    socket.AF_UNSPEC, socket.SOCK_DGRAM)), primary_bypass=True)
    entered, release = threading.Event(), threading.Event()
    def planned(*_args):
        entered.set()
        assert release.wait(2)
        return plan
    owner.resolve_destination = planned
    try:
        association.udp.sendto(packet("stale.example", rejected.address[1], b"rejected", atyp=3), association.relay)
        assert entered.wait(1)
        owner.update_paths([second])
        release.set()
        association.udp.settimeout(0.15)
        with pytest.raises(socket.timeout):
            association.udp.recvfrom(65535)
        assert association.thread.is_alive(), "unavailable new bypass flow terminated established UDP flows"
        association.udp.settimeout(1)
        assert association.exchange(*established.address[:2], b"still-live")[2] == b"still-live"
        assert established.received.get(timeout=1)[1] == original_peer
        assert rejected.received.empty()
        assert owner.scheduler.load_snapshot() == {first: 1}
    finally:
        release.set()


def test_udp_send_failure_transfers_reservation_to_fallback_path(origins, associations, monkeypatch):
    origin = origins()
    first = AdapterPath("Failing send", 0, "127.0.0.2")
    second = AdapterPath("Fallback", 0, "127.0.0.3")
    owner = EngineOwner([first, second])
    association = associations(owner)
    class FailingSendSocket(socket.socket):
        def send(self, data, *args):
            if self.getsockname()[0] == first.ipv4_address:
                raise OSError("injected first datagram send failure")
            return super().send(data, *args)
    monkeypatch.setattr(socket, "socket", FailingSendSocket)
    assert association.exchange(*origin.address[:2], b"fallback-send")[2] == b"fallback-send"
    assert origin.received.get(timeout=1)[1][0] == second.ipv4_address
    assert owner.scheduler.load_snapshot() == {second: 1}
    assert owner.telemetry_snapshot()["active_connections"] == 1
    assert owner.telemetry_snapshot()["adapters"][0]["errors"] == 1


def test_udp_reserves_pending_weighted_paths_before_real_bind(origins, associations, monkeypatch):
    from collections import Counter
    import proxy_engine
    first = AdapterPath("Fast", 0, "127.0.0.2", weight=3)
    second = AdapterPath("Slow", 0, "127.0.0.3", weight=1)
    scheduler = PathScheduler([first, second], strategy="least_loaded")
    origin = origins()
    owners = [EngineOwner([first, second]) for _ in range(8)]
    for owner in owners:
        owner.scheduler = scheduler
    entered, release = Queue(), threading.Event()
    original_bind = proxy_engine._bind_socket
    def gated_bind(sock, path, family, **kwargs):
        original_bind(sock, path, family, **kwargs)
        entered.put(path)
        assert release.wait(3)
    monkeypatch.setattr(proxy_engine, "_bind_socket", gated_bind)
    clients = [associations(owner) for owner in owners]
    try:
        for client in clients:
            client.udp.sendto(packet(*origin.address[:2], b"pending-udp"), client.relay)
        paths = [entered.get(timeout=1) for _ in clients]
        assert all(owner.telemetry_snapshot()["active_connections"] == 0 for owner in owners)
        assert Counter(paths) == {first: 6, second: 2}, "UDP selection did not reserve pending path load"
        assert scheduler.load_snapshot() == {first: 6, second: 2}
        release.set()
        for client in clients:
            assert unpack_packet(client.udp.recvfrom(65535)[0])[2] == b"pending-udp"
        assert scheduler.load_snapshot() == {first: 6, second: 2}
    finally:
        for owner in owners:
            owner.stop_event.set()
        release.set()
        for client in clients:
            client.peer.shutdown(socket.SHUT_WR)
        for client in clients:
            client.thread.join(2)
            assert not client.thread.is_alive()
        assert scheduler.load_snapshot() == {}


def test_udp_tries_ipv4_on_same_path_after_ipv6_source_bind_failure(origins, associations, monkeypatch):
    origin = origins()
    path = AdapterPath("dual stack", 0, "127.0.0.2", ipv6_address="2001:db8::222")
    owner = Owner([path])
    association = associations(owner)
    actual = socket.getaddrinfo
    calls = []
    def dual_stack(host, port, *args, **kwargs):
        calls.append((host, port))
        return (actual("::1", port, socket.AF_INET6, socket.SOCK_DGRAM) +
                actual("127.0.0.1", port, socket.AF_INET, socket.SOCK_DGRAM))
    monkeypatch.setattr(socket, "getaddrinfo", dual_stack)
    assert association.exchange("dual.example", origin.address[1], b"v4-fallback", atyp=3)[2] == b"v4-fallback"
    assert origin.received.get(timeout=1)[1][0] == "127.0.0.2"
    assert owner.flow_openings()[0][1] == path
    assert calls == [("dual.example", origin.address[1])]


def test_engine_udp_policy_uses_the_same_dns_candidates(origins, associations, monkeypatch):
    from proxy_engine import LocalProxyEngine
    from routing_rules import BypassRules
    origin = origins()
    engine = LocalProxyEngine([AdapterPath("NIC", 18, "192.0.2.10")], bypass_rules=BypassRules())
    owner = Owner()
    owner.resolve_destination = engine.resolve_destination
    owner.paths_for_destination = engine.paths_for_destination
    association = associations(owner)
    actual = socket.getaddrinfo
    calls = []
    def rebinding(host, port, *args, **kwargs):
        calls.append((host, port))
        return actual("127.0.0.1" if len(calls) == 1 else "127.0.0.2", port, *args, **kwargs)
    monkeypatch.setattr(socket, "getaddrinfo", rebinding)
    assert association.exchange("rebind.example", origin.address[1], b"validated", atyp=3)[2] == b"validated"
    assert calls == [("rebind.example", origin.address[1])]


def test_stuck_dns_worker_does_not_stall_process_exit():
    src = str(Path(__file__).resolve().parents[1] / "src")
    probe = f'''
import sys, socket, threading
sys.path.insert(0, {src!r})
from udp_proxy import _resolver_pool, _resolve_destination
entered = threading.Event()
def stuck_dns(*args, **kwargs):
    entered.set()
    threading.Event().wait()
socket.getaddrinfo = stuck_dns
class Owner:
    def paths_for_destination(self, host, client):
        return (object(),)
job = _resolver_pool.submit(lambda: _resolve_destination(Owner(), None, "localhost", 53))
assert entered.wait(1)
_resolver_pool.cancel(job)
print("cancelled stuck DNS consumer", flush=True)
'''
    result = subprocess.run([sys.executable, "-c", probe], capture_output=True, text=True, timeout=4)
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "cancelled stuck DNS consumer"
