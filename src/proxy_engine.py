"""Loopback HTTP/HTTPS and SOCKS5 proxies with per-connection NIC selection."""

from __future__ import annotations

from dataclasses import dataclass
from collections import OrderedDict
from http import HTTPStatus
import ipaddress
import math
import selectors
import socket
import socketserver
import sys
import struct
import threading
from urllib.parse import urlsplit
from bounded_resolver import resolver_pool, RESOLUTION_TIMEOUT


HTTP_PROXY_HOST = "127.0.0.1"
HTTP_PROXY_PORT = 10801
SOCKS_PROXY_PORT = 10800
MAX_CLIENTS = 64
MAX_HEADER_BYTES = 64 * 1024
MAX_RELAY_BUFFER = 1024 * 1024
IP_UNICAST_IF = getattr(socket, "IP_UNICAST_IF", 31)


@dataclass(frozen=True)
class AdapterPath:
    name: str
    interface_index: int
    ipv4_address: str = ""
    gateway: str = ""
    ipv6_address: str = ""
    ipv6_gateway: str = ""
    ipv6_interface_index: int = 0
    link_speed_mbps: float = 0.0
    metric: int = 0
    is_virtual: bool = False
    adapter_name: str = ""
    weight: float = 1.0


LOCAL_BYPASS_PATH = AdapterPath("Local bypass", 0, "0.0.0.0", ipv6_address="::")


@dataclass(frozen=True)
class FlowPlan:
    paths: tuple[AdapterPath, ...]
    addresses: tuple
    pooled: bool = False
    primary_bypass: bool = False

    def __iter__(self):
        yield self.paths
        yield self.addresses


class PathReservation:
    """One pending load unit, transferred to socket ownership or released."""
    def __init__(self, scheduler, path):
        self.scheduler, self.path, self.active = scheduler, path, True

    def release(self):
        with self.scheduler._lock:
            if self.active:
                self.scheduler._closed_unlocked(self.path)
                self.active = False

    def move(self, path):
        with self.scheduler._lock:
            if not self.active:
                raise OSError("Pending path reservation was cancelled.")
            if path != self.path:
                self.scheduler._closed_unlocked(self.path)
                self.scheduler._opened_unlocked(path)
                self.path = path

    def claim(self, scheduler, path):
        with self.scheduler._lock:
            if scheduler is not self.scheduler or not self.active or path != self.path:
                raise OSError("Pending path reservation is no longer valid.")
            self.active = False  # Load remains, now owned by the established socket.


class PathScheduler:
    """Distribute new flows by smooth weight or live interface connection load.

    Optional host affinity trades parallel-stream aggregation for session
    compatibility. Pool changes affect only new flows, never established sockets.
    """

    MAX_AFFINITY_HOSTS = 4096

    def __init__(self, paths: list[AdapterPath], *, host_affinity: bool = False,
                 strategy: str = "weighted_round_robin"):
        if not paths:
            raise ValueError("Connect at least one usable network adapter before starting routing.")
        if strategy not in ("weighted_round_robin", "least_loaded"):
            raise ValueError("Unknown scheduling strategy.")
        self._validate_weights(paths)
        self._paths = tuple(paths)
        self._host_affinity = host_affinity
        self.strategy = strategy
        self._loads = {}
        self._load_paths = {}
        self._index = 0
        self._current_weights = [0.0] * len(paths)
        self._host_paths: OrderedDict[str, AdapterPath] = OrderedDict()
        self._lock = threading.Lock()

    def ordered_paths(self, host: str) -> tuple[AdapterPath, ...]:
        with self._lock:
            return self._ordered_paths_unlocked(host)

    def paths_snapshot(self):
        with self._lock:
            return self._paths

    def reserve_ordered_paths(self, host: str, paths=None):
        """Selection and the first pending load increment are one atomic action."""
        with self._lock:
            ordered = self._ordered_paths_unlocked(host) if paths is None else tuple(paths)
            if not ordered:
                raise OSError("No selected adapter is available for new connections.")
            self._opened_unlocked(ordered[0])
            return ordered, PathReservation(self, ordered[0])

    def _ordered_paths_unlocked(self, host):
        key = host.rstrip(".").lower()
        if not self._paths:
            return ()
        preferred = self._host_paths.get(key) if self._host_affinity else None
        if preferred is None:
            if self.strategy == "least_loaded":
                chosen = min(range(len(self._paths)), key=lambda i: (
                    self._loads.get(self._load_key(self._paths[i]), 0) / self._paths[i].weight,
                    (i - self._index) % len(self._paths),
                ))
                self._index = (chosen + 1) % len(self._paths)
            else:
                weights = [path.weight for path in self._paths]
                for index, weight in enumerate(weights):
                    self._current_weights[index] += weight
                chosen = max(range(len(weights)), key=self._current_weights.__getitem__)
                self._current_weights[chosen] -= sum(weights)
            preferred = self._paths[chosen]
            if self._host_affinity:
                self._host_paths[key] = preferred
                if len(self._host_paths) > self.MAX_AFFINITY_HOSTS:
                    self._host_paths.popitem(last=False)
        else:
            self._host_paths.move_to_end(key)
        start = self._paths.index(preferred)
        return self._paths[start:] + self._paths[:start]

    @staticmethod
    def _load_key(path: AdapterPath):
        return path.interface_index if path.interface_index > 0 else (0, path.ipv4_address, path.ipv6_address)

    def connection_opened(self, path: AdapterPath) -> None:
        with self._lock:
            self._opened_unlocked(path)

    def _opened_unlocked(self, path):
        key = self._load_key(path)
        self._loads[key] = self._loads.get(key, 0) + 1
        self._load_paths[key] = path

    def connection_closed(self, path: AdapterPath) -> None:
        with self._lock:
            self._closed_unlocked(path)

    def _closed_unlocked(self, path):
        key = self._load_key(path)
        count = self._loads.get(key, 0)
        if count <= 1:
            self._loads.pop(key, None)
            self._load_paths.pop(key, None)
        else:
            self._loads[key] = count - 1

    def load_snapshot(self) -> dict[AdapterPath, int]:
        with self._lock:
            return {self._load_paths[key]: count for key, count in self._loads.items() if count > 0}

    @staticmethod
    def _validate_weights(paths: list[AdapterPath]) -> None:
        for path in paths:
            if not isinstance(path.weight, (int, float)) or not math.isfinite(path.weight) or path.weight <= 0:
                raise ValueError("Each adapter weight must be a finite positive number.")

    def update_paths(self, paths: list[AdapterPath]) -> None:
        """Update new-flow eligibility without touching established sockets."""
        self._validate_weights(paths)
        with self._lock:
            if tuple(paths) == self._paths:
                return
            self._paths = tuple(paths)
            for path in paths:
                key = self._load_key(path)
                if key in self._loads:
                    self._load_paths[key] = path
            self._current_weights = [0.0] * len(paths)
            self._host_paths = OrderedDict(
                (host, path) for host, path in self._host_paths.items() if path in self._paths
            )

    def prefer(self, host: str, path: AdapterPath) -> None:
        """Remember a successful fallback so later sessions stick to that link."""
        key = host.rstrip(".").lower()
        with self._lock:
            if not self._host_affinity or path not in self._paths:
                return
            self._host_paths[key] = path
            self._host_paths.move_to_end(key)


def _bind_socket(sock: socket.socket, path: AdapterPath, family: int, *, destination=None) -> None:
    """Pin both the source IP and Windows egress interface; never weak-host route."""
    source = path.ipv6_address if family == socket.AF_INET6 else path.ipv4_address
    if source and ipaddress.ip_address(source.split("%", 1)[0]).is_unspecified:
        if path.interface_index != 0 or destination is None or not ipaddress.ip_address(
            destination[0].split("%", 1)[0]
        ).is_loopback:
            raise OSError("Wildcard local bypass is only allowed for a resolved loopback destination.")
    if family == socket.AF_INET6:
        if not path.ipv6_address:
            raise OSError(f"{path.name} has no usable IPv6 source address.")
        index = path.ipv6_interface_index or path.interface_index
        if sys.platform == "win32" and index > 0:
            # IPV6_UNICAST_IF uses host byte order, unlike the IPv4 option.
            sock.setsockopt(socket.IPPROTO_IPV6, getattr(socket, "IPV6_UNICAST_IF", 31), index)
        source = path.ipv6_address.split("%", 1)[0]
        scope = index if ipaddress.ip_address(source).is_link_local else 0
        sock.bind((source, 0, 0, scope))
    else:
        if not path.ipv4_address:
            raise OSError(f"{path.name} has no usable IPv4 source address.")
        if sys.platform == "win32" and path.interface_index > 0:
            # A packed unsigned index also handles indices above signed-int range.
            sock.setsockopt(socket.IPPROTO_IP, IP_UNICAST_IF, struct.pack("!I", path.interface_index))
        sock.bind((path.ipv4_address, 0))


def _open_on_path(path: AdapterPath, host: str, port: int, *, owner=None, addresses=None) -> socket.socket:
    """Open a TCP flow pinned to a compatible IPv4/IPv6 source and interface."""
    errors = []
    if addresses is None:
        addresses = socket.getaddrinfo(host, port, socket.AF_UNSPEC, socket.SOCK_STREAM)
    for family, socktype, proto, _, address in addresses:
        if (family == socket.AF_INET and not path.ipv4_address) or (
            family == socket.AF_INET6 and not path.ipv6_address
        ):
            continue
        if owner is not None and owner.stop_event.is_set():
            raise OSError("Routing stopped before opening an outbound socket.")
        sock = socket.socket(family, socktype, proto)
        try:
            if owner is not None and not owner.track_socket(sock):
                raise OSError("Routing stopped before opening the connection.")
            sock.settimeout(5)
            _bind_socket(sock, path, family, destination=address)
            sock.connect(address)
            sock.settimeout(None)
            return sock
        except OSError as exc:
            errors.append(f"{path.name}: {exc}")
            if owner is not None:
                owner.untrack_socket(sock)
            sock.close()
    raise OSError("; ".join(errors) or "No compatible IPv4/IPv6 address was returned for this adapter.")


def _connect_any(owner: "LocalProxyEngine", host: str, port: int, client=None) -> tuple[socket.socket, AdapterPath]:
    errors = []
    job = resolver_pool.submit(lambda: owner.resolve_destination(host, port, client, socket.SOCK_STREAM))
    if job is None:
        raise OSError("Destination resolver queue is full.")
    plan = resolver_pool.wait(job, owner.stop_event, client, RESOLUTION_TIMEOUT, allow_half_close=True)
    paths, reservation = owner.reserve_destination(host, plan)
    try:
        for path in paths:
            if owner.stop_event.is_set():
                raise OSError("Routing stopped before opening the connection.")
            reservation.move(path)
            upstream = None
            try:
                upstream = _open_on_path(path, host, port, owner=owner, addresses=plan.addresses)
                if not owner.track_socket(upstream, path, reservation=reservation):
                    raise OSError("Boost stopped while opening the connection.")
                owner.scheduler.prefer(host, path)
                return upstream, path
            except OSError as exc:
                if upstream is not None:
                    owner.untrack_socket(upstream)
                    upstream.close()
                if not owner.stop_event.is_set():
                    owner.record_failure(path, str(exc))
                errors.append(str(exc))
    finally:
        owner.release_reservation(reservation)
    raise OSError("No selected adapter could connect: " + " | ".join(errors))


def _read_headers(sock: socket.socket) -> tuple[bytes, bytes]:
    data = bytearray()
    sock.settimeout(15)
    while b"\r\n\r\n" not in data:
        chunk = sock.recv(4096)
        if not chunk:
            raise ConnectionError("Client closed before sending request headers.")
        data.extend(chunk)
        if len(data) > MAX_HEADER_BYTES:
            raise ValueError("Proxy request headers are too large.")
    end = data.index(b"\r\n\r\n") + 4
    return bytes(data[:end]), bytes(data[end:])


def _send_http_error(sock: socket.socket, status: HTTPStatus, detail: str) -> None:
    body = (detail + "\n").encode("utf-8", errors="replace")
    response = (
        f"HTTP/1.1 {status.value} {status.phrase}\r\n"
        "Content-Type: text/plain; charset=utf-8\r\n"
        f"Content-Length: {len(body)}\r\n"
        "Connection: close\r\n\r\n"
    ).encode("ascii") + body
    try:
        sock.sendall(response)
    except OSError:
        pass


def _parse_authority(authority: str, default_port: int) -> tuple[str, int]:
    authority = authority.strip()
    if not authority:
        raise ValueError("Invalid destination host or port.")
    if authority.startswith("["):
        closing = authority.find("]")
        if closing < 0:
            raise ValueError("Invalid bracketed IPv6 destination.")
        host = authority[1:closing]
        ipaddress.IPv6Address(host.split("%", 1)[0])
        suffix = authority[closing + 1:]
        if suffix and (not suffix.startswith(":") or not suffix[1:].isdecimal()):
            raise ValueError("Invalid destination port.")
        port = int(suffix[1:]) if suffix else default_port
        if not 1 <= port <= 65535:
            raise ValueError("Invalid destination port.")
        return host, port
    host, separator, port_text = authority.rpartition(":")
    if not separator:
        host, port = authority, default_port
    else:
        if not port_text.isdecimal():
            raise ValueError("Invalid destination port.")
        port = int(port_text)
    if not host or not 1 <= port <= 65535:
        raise ValueError("Invalid destination host or port.")
    return host, port


def _relay(
    client: socket.socket,
    upstream: socket.socket,
    stop_event: threading.Event,
    initial_to_upstream: bytes = b"",
    on_transfer=None,
) -> None:
    """Relay with bounded buffers, back-pressure, and TCP half-close support."""
    try:
        client.setblocking(False)
        upstream.setblocking(False)
        with selectors.DefaultSelector() as selector:
            peers = {client: upstream, upstream: client}
            buffers = {client: bytearray(), upstream: bytearray()}
            if initial_to_upstream:
                buffers[upstream].extend(initial_to_upstream)
            read_open = {client, upstream}
            write_shutdown = set()

            def update(sock: socket.socket) -> None:
                events = 0
                peer = peers[sock]
                if sock in read_open and len(buffers[peer]) < MAX_RELAY_BUFFER:
                    events |= selectors.EVENT_READ
                if buffers[sock]:
                    events |= selectors.EVENT_WRITE
                try:
                    selector.get_key(sock)
                    if events:
                        selector.modify(sock, events)
                    else:
                        selector.unregister(sock)
                except KeyError:
                    if events:
                        selector.register(sock, events)

            update(client)
            update(upstream)
            while not stop_event.is_set():
                if not read_open and not any(buffers.values()):
                    return
                try:
                    events = selector.select(timeout=0.25)
                except (OSError, ValueError):
                    return
                for key, mask in events:
                    source = key.fileobj
                    peer = peers[source]
                    if mask & selectors.EVENT_READ:
                        try:
                            chunk = source.recv(min(64 * 1024, MAX_RELAY_BUFFER - len(buffers[peer])))
                        except BlockingIOError:
                            chunk = None
                        except OSError:
                            return
                        if chunk is None:
                            pass
                        elif chunk:
                            buffers[peer].extend(chunk)
                        else:
                            read_open.discard(source)
                            if not buffers[peer] and peer not in write_shutdown:
                                try:
                                    peer.shutdown(socket.SHUT_WR)
                                except OSError:
                                    pass
                                write_shutdown.add(peer)
                    if mask & selectors.EVENT_WRITE and buffers[source]:
                        try:
                            sent = source.send(buffers[source])
                        except BlockingIOError:
                            sent = 0
                        except OSError:
                            return
                        if sent:
                            if on_transfer is not None:
                                on_transfer(sent if source is upstream else 0, sent if source is client else 0)
                            del buffers[source][:sent]
                        if not buffers[source] and peer not in read_open and source not in write_shutdown:
                            try:
                                source.shutdown(socket.SHUT_WR)
                            except OSError:
                                pass
                            write_shutdown.add(source)
                    update(source)
                    update(peer)
    except (OSError, ValueError):
        return


class _BoundedThreadingTCPServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 128

    def __init__(self, address, handler, owner):
        self.owner = owner
        super().__init__(address, handler, bind_and_activate=True)

    def process_request(self, request, client_address):
        if not self.owner.acquire_client_slot():
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self.owner.release_client_slot()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.owner.release_client_slot()


class _HTTPProxyHandler(socketserver.BaseRequestHandler):
    def handle(self):
        client = self.request
        owner = self.server.owner
        upstream = None
        if not owner.track_socket(client):
            return
        try:
            header, initial_body = _read_headers(client)
            lines = header[:-4].split(b"\r\n")
            parts = lines[0].decode("latin-1").split(" ", 2)
            if len(parts) != 3:
                _send_http_error(client, HTTPStatus.BAD_REQUEST, "Malformed HTTP request line.")
                return
            method, target, version = parts
            if method.upper() == "CONNECT":
                host, port = _parse_authority(target, 443)
                upstream, path = _connect_any(owner, host, port, client)
                adapter_label = path.name.replace("\r", " ").replace("\n", " ").encode("ascii", "backslashreplace").decode("ascii")
                client.sendall(
                    f"{version} 200 Connection established\r\n"
                    f"X-NetFusion-Adapter: {adapter_label}\r\n\r\n".encode("ascii")
                )
                _relay(client, upstream, owner.stop_event, initial_body, owner.transfer_callback(path))
                return

            parsed = urlsplit(target)
            if parsed.scheme.lower() != "http" or not parsed.hostname:
                _send_http_error(
                    client, HTTPStatus.BAD_REQUEST,
                    "Use an HTTP proxy request or HTTPS CONNECT with a valid destination.",
                )
                return
            host = parsed.hostname
            port = 80 if parsed.port is None else parsed.port
            if not 1 <= port <= 65535:
                raise ValueError("Invalid destination port.")
            upstream, path = _connect_any(owner, host, port, client)
            path_and_query = parsed.path or "/"
            if parsed.query:
                path_and_query += "?" + parsed.query
            output = [f"{method} {path_and_query} {version}\r\n"]
            for raw_line in lines[1:]:
                name = raw_line.split(b":", 1)[0].strip().lower()
                if name not in (b"proxy-authorization", b"proxy-connection", b"connection"):
                    output.append(raw_line.decode("latin-1") + "\r\n")
            output.append("Connection: close\r\n\r\n")
            forwarded = "".join(output).encode("latin-1") + initial_body
            upstream.sendall(forwarded)
            owner.record_transfer(path, upload=len(forwarded))
            _relay(client, upstream, owner.stop_event, on_transfer=owner.transfer_callback(path))
        except (OSError, ValueError, UnicodeError, ConnectionError) as exc:
            _send_http_error(client, HTTPStatus.BAD_GATEWAY, f"NetFusion could not open this connection: {exc}")
        finally:
            if upstream is not None:
                owner.untrack_socket(upstream)
                upstream.close()
            owner.untrack_socket(client)


class _SOCKS5Handler(socketserver.BaseRequestHandler):
    def handle(self):
        client = self.request
        owner = self.server.owner
        upstream = None
        if not owner.track_socket(client):
            return
        try:
            client.settimeout(10)
            greeting = self._recv_exact(client, 2)
            if len(greeting) != 2 or greeting[0] != 5:
                return
            methods = self._recv_exact(client, greeting[1])
            if 0 not in methods:
                client.sendall(b"\x05\xff")
                return
            client.sendall(b"\x05\x00")
            header = self._recv_exact(client, 4)
            if len(header) != 4 or header[0] != 5 or header[2] != 0 or header[1] not in (1, 3):
                client.sendall(b"\x05\x07\x00\x01\x00\x00\x00\x00\x00\x00")
                return
            atyp = header[3]
            if atyp == 1:
                host = socket.inet_ntoa(self._recv_exact(client, 4))
            elif atyp == 3:
                size = self._recv_exact(client, 1)[0]
                host = self._recv_exact(client, size).decode("idna")
            elif atyp == 4:
                host = socket.inet_ntop(socket.AF_INET6, self._recv_exact(client, 16))
            else:
                client.sendall(b"\x05\x08\x00\x01\x00\x00\x00\x00\x00\x00")
                return
            port = struct.unpack("!H", self._recv_exact(client, 2))[0]
            if header[1] == 3:
                from udp_proxy import serve_udp_association
                serve_udp_association(owner, client, host, port)
                return
            if not port:
                raise ValueError("Invalid destination port.")
            upstream, path = _connect_any(owner, host, port, client)
            client.sendall(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
            _relay(client, upstream, owner.stop_event, on_transfer=owner.transfer_callback(path))
        except (OSError, ValueError, UnicodeError, ConnectionError):
            try:
                client.sendall(b"\x05\x01\x00\x01\x00\x00\x00\x00\x00\x00")
            except OSError:
                pass
        finally:
            if upstream is not None:
                owner.untrack_socket(upstream)
                upstream.close()
            owner.untrack_socket(client)

    @staticmethod
    def _recv_exact(sock: socket.socket, count: int) -> bytes:
        result = bytearray()
        while len(result) < count:
            chunk = sock.recv(count - len(result))
            if not chunk:
                raise ConnectionError("SOCKS client disconnected during negotiation.")
            result.extend(chunk)
        return bytes(result)


class LocalProxyEngine:
    """Owns loopback listeners and enforces single-start, bounded clients, and cleanup."""

    def __init__(
        self,
        paths: list[AdapterPath],
        http_address=(HTTP_PROXY_HOST, HTTP_PROXY_PORT),
        socks_address=(HTTP_PROXY_HOST, SOCKS_PROXY_PORT),
        *, bypass_rules=None, primary_path: AdapterPath | None = None,
        strategy: str = "weighted_round_robin", host_affinity: bool = False,
        process_resolver=None,
    ):
        self.scheduler = PathScheduler(paths, strategy=strategy, host_affinity=host_affinity)
        self.bypass_rules = bypass_rules
        self.process_resolver = process_resolver
        if bypass_rules is not None and bypass_rules.processes and process_resolver is None:
            from routing_rules import ProcessResolver
            self.process_resolver = ProcessResolver()
        self._policy_lock = threading.Lock()
        self._primary_path = primary_path or min(paths, key=lambda path: (path.is_virtual, path.metric, path.interface_index))
        self._primary_key = PathScheduler._load_key(self._primary_path)
        self._primary_available = True
        self.stop_event = threading.Event()
        self._http_address = http_address
        self._socks_address = socks_address
        self._servers = []
        self._threads = []
        self._state_lock = threading.Lock()
        self._state = "new"
        self._active_lock = threading.Lock()
        self._active_sockets = set()
        self._socket_paths = {}
        self._reservations = set()
        self._traffic = {}
        self._client_slots = threading.BoundedSemaphore(MAX_CLIENTS)

    def update_paths(self, paths: list[AdapterPath]) -> None:
        with self._policy_lock:
            self.scheduler.update_paths(paths)
            self._primary_available = False
            for path in paths:
                if PathScheduler._load_key(path) == self._primary_key:
                    self._primary_path = path
                    self._primary_available = True
                    break

    @property
    def primary_path(self):
        with self._policy_lock:
            return self._primary_path

    def _available_primary_unlocked(self):
        if not self._primary_available:
            raise OSError("Primary bypass adapter is unavailable. Restart Boost to capture a new primary interface.")
        return self._primary_path

    def paths_for_destination(self, host: str, client=None) -> tuple[AdapterPath, ...]:
        """Compatibility policy query; connectors must consume resolve_destination."""
        try:
            address = ipaddress.ip_address(host.split("%", 1)[0])
            addresses = [str(address)]
        except ValueError:
            try:
                addresses = list({row[4][0] for row in socket.getaddrinfo(host, None)})
            except OSError:
                addresses = []
        bypass = self._bypass_paths(host, client, addresses)
        return bypass if bypass is not None else self.scheduler.ordered_paths(host)

    def resolve_destination(self, host: str, port: int, client=None,
                            socktype=socket.SOCK_STREAM):
        """Resolve once and carry the same numeric candidates through policy/dial."""
        addresses = tuple(socket.getaddrinfo(host, port, socket.AF_UNSPEC, socktype))
        bypass = self._bypass_paths(host, client, [row[4][0] for row in addresses])
        return FlowPlan(self.scheduler.paths_snapshot() if bypass is None else bypass,
                        addresses, pooled=bypass is None,
                        primary_bypass=bypass is not None and bypass != (LOCAL_BYPASS_PATH,))

    def _bypass_paths(self, host, client, addresses):
        if self.bypass_rules is not None:
            process = None
            if client is not None and self.process_resolver is not None:
                try:
                    process = self.process_resolver.process_for_connection(client.getpeername(), client.getsockname())
                except OSError:
                    pass

            if self.bypass_rules.should_bypass(host, process=process, resolved_addresses=addresses):
                if addresses and all(ipaddress.ip_address(value.split("%", 1)[0]).is_loopback for value in addresses):
                    return (LOCAL_BYPASS_PATH,)
                with self._policy_lock:
                    return (self._available_primary_unlocked(),)
        return None

    def reserve_destination(self, host, plan):
        with self._active_lock:
            if self.stop_event.is_set():
                raise OSError("Routing stopped before reserving an outbound path.")
            with self._policy_lock:
                fixed = ((self._available_primary_unlocked(),) if plan.primary_bypass
                         else plan.paths)
                paths, reservation = self.scheduler.reserve_ordered_paths(
                    host, None if plan.pooled else fixed)
            self._reservations.add(reservation)
            return paths, reservation

    def release_reservation(self, reservation):
        with self._active_lock:
            self._reservations.discard(reservation)
            reservation.release()

    @property
    def addresses(self) -> tuple[tuple[str, int], tuple[str, int]]:
        http = self._servers[0].server_address if self._servers else self._http_address
        socks = self._servers[1].server_address if len(self._servers) > 1 else self._socks_address
        return http, socks

    def acquire_client_slot(self) -> bool:
        return self._client_slots.acquire(blocking=False)

    def release_client_slot(self) -> None:
        self._client_slots.release()

    def track_socket(self, sock: socket.socket, path: AdapterPath | None = None,
                     *, reservation=None) -> bool:
        with self._active_lock:
            if self.stop_event.is_set():
                accepted = False
            else:
                self._active_sockets.add(sock)
                if path is not None and sock not in self._socket_paths:
                    if reservation is not None:
                        reservation.claim(self.scheduler, path)
                        self._reservations.discard(reservation)
                    else:
                        self.scheduler.connection_opened(path)
                    self._socket_paths[sock] = path
                    stats = self._stats_for(path)
                    stats["active_connections"] += 1
                    stats["connections_opened"] += 1
                accepted = True
        if not accepted:
            try:
                sock.close()
            except OSError:
                pass
        return accepted

    def untrack_socket(self, sock: socket.socket) -> None:
        with self._active_lock:
            self._active_sockets.discard(sock)
            path = self._socket_paths.pop(sock, None)
            if path is not None:
                self.scheduler.connection_closed(path)
                self._stats_for(path)["active_connections"] -= 1

    def _stats_for(self, path: AdapterPath) -> dict:
        """Return a per-interface counter row while the active lock is held."""
        return self._traffic.setdefault(path.interface_index, {
            "name": path.name, "adapter_name": path.adapter_name,
            "source_ipv4": path.ipv4_address, "source_ipv6": path.ipv6_address,
            "rx_bytes": 0, "tx_bytes": 0, "active_connections": 0,
            "connections_opened": 0, "errors": 0, "last_error": "",
        })

    def record_transfer(self, path: AdapterPath, upload: int = 0, download: int = 0) -> None:
        with self._active_lock:
            stats = self._stats_for(path)
            stats["tx_bytes"] += upload
            stats["rx_bytes"] += download

    def record_failure(self, path: AdapterPath, message: str = "") -> None:
        with self._active_lock:
            stats = self._stats_for(path)
            stats["errors"] += 1
            stats["last_error"] = message[-1024:]

    def transfer_callback(self, path: AdapterPath):
        return lambda upload, download: self.record_transfer(path, upload, download)

    def telemetry_snapshot(self) -> dict:
        with self._active_lock:
            rows = {index: dict(stats) for index, stats in self._traffic.items()}
        return {
            "adapters": rows,
            "rx_bytes": sum(row["rx_bytes"] for row in rows.values()),
            "tx_bytes": sum(row["tx_bytes"] for row in rows.values()),
            "active_connections": sum(row["active_connections"] for row in rows.values()),
        }

    def start(self) -> None:
        with self._state_lock:
            if self._state != "new":
                raise RuntimeError("A proxy engine instance can only be started once.")
            self._state = "starting"
        try:
            for address, handler in (
                (self._http_address, _HTTPProxyHandler),
                (self._socks_address, _SOCKS5Handler),
            ):
                server = _BoundedThreadingTCPServer(address, handler, self)
                thread = threading.Thread(target=server.serve_forever, daemon=True)
                try:
                    thread.start()
                except Exception:
                    server.server_close()
                    raise
                self._servers.append(server)
                self._threads.append(thread)
        except Exception:
            self.stop()
            raise
        with self._state_lock:
            self._state = "running"

    def stop(self) -> None:
        with self._state_lock:
            if self._state == "stopped":
                return
            self._state = "stopping"
            self.stop_event.set()
        with self._active_lock:
            active = tuple(self._active_sockets)
            for reservation in self._reservations:
                reservation.release()
            self._reservations.clear()
        for sock in active:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                sock.close()
            except OSError:
                pass
        for sock in active:
            self.untrack_socket(sock)
        for server in self._servers:
            try:
                server.shutdown()
            except (OSError, RuntimeError):
                pass
        for server in self._servers:
            try:
                server.server_close()
            except OSError:
                pass
        for thread in self._threads:
            thread.join(timeout=2)
        self._servers.clear()
        self._threads.clear()
        with self._state_lock:
            self._state = "stopped"
