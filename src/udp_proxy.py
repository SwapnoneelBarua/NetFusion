"""Loopback SOCKS5 UDP ASSOCIATE datagram relay."""
from __future__ import annotations

from contextlib import suppress
import ipaddress
import errno
import selectors
import socket
import struct
import time
from bounded_resolver import (resolver_pool as _resolver_pool, MAX_RESOLVER_WORKERS,
                              MAX_RESOLVER_REQUESTS, RESOLUTION_TIMEOUT)


MAX_DATAGRAM_SIZE = 65535
MAX_FLOWS = 64
FLOW_IDLE_TIMEOUT = 60.0
POLL_INTERVAL = 0.05

MAX_PENDING_FLOWS = 16
MAX_PENDING_DATAGRAMS = 8
MAX_PENDING_BYTES = 256 * 1024


def _resolve_destination(owner, client, host, port):
    planner = getattr(owner, "resolve_destination", None)
    if planner is not None:
        return planner(host, port, client, socket.SOCK_DGRAM)
    resolver = getattr(owner, "paths_for_destination", None)
    paths = resolver(host, client) if resolver is not None else owner.scheduler.ordered_paths(host)
    if not paths:
        return None
    addresses = socket.getaddrinfo(host, port, socket.AF_UNSPEC, socket.SOCK_DGRAM)
    return paths, addresses


def _parse_packet(data: bytes):
    if len(data) < 4 or data[:3] != b"\x00\x00\x00" or data[3] not in (1, 3, 4):
        return None
    if data[3] == 3:
        if len(data) < 5 or data[4] == 0:
            return None
        end = 5 + data[4]
        if len(data) < end + 2:
            return None
        try:
            host = data[5:end].decode("idna")
        except UnicodeError:
            return None
        if any(ord(character) <= 32 or ord(character) == 127 for character in host):
            return None
    else:
        family, end = (socket.AF_INET, 8) if data[3] == 1 else (socket.AF_INET6, 20)
        if len(data) < end + 2:
            return None
        host = socket.inet_ntop(family, data[4:end])
    if len(data) < end + 2:
        return None
    port = struct.unpack("!H", data[end:end + 2])[0]
    if port == 0:
        return None
    return host, port, data[end + 2:]


def _address_header(family, address):
    atyp = 4 if family == socket.AF_INET6 else 1
    return bytes([atyp]) + socket.inet_pton(family, address[0]) + struct.pack("!H", address[1])


def serve_udp_association(owner, client, requested_host, requested_port) -> None:
    """Send the SOCKS reply and relay until TCP EOF or the engine stops.

    The caller retains ownership of the TCP control socket. This function owns,
    tracks and closes the loopback relay and all adapter-bound UDP sockets.
    """
    # The SOCKS handler imports this function lazily; avoid the reverse cycle.
    from proxy_engine import _bind_socket

    relay = None
    replied = False
    upstreams = {}
    destinations = {}
    last_active = {}
    pending = {}
    pending_bytes = 0
    selector = selectors.DefaultSelector()

    def dispose(sock):
        with suppress(KeyError, ValueError, OSError):
            selector.unregister(sock)
        flow = upstreams.pop(sock, None)
        last_active.pop(sock, None)
        if flow is not None:
            destinations.pop(flow[1], None)
        owner.untrack_socket(sock)
        sock.close()

    def control_alive():
        if owner.stop_event.is_set():
            return False
        try:
            return bool(client.recv(1, socket.MSG_PEEK))
        except BlockingIOError:
            return True
        except OSError:
            return False

    def remove_pending(destination_key):
        nonlocal pending_bytes
        job, sender, payloads, created = pending.pop(destination_key)
        _resolver_pool.cancel(job)
        pending_bytes -= sum(map(len, payloads))
        return sender, payloads

    def open_flow(destination_key, sender, payloads, plan):
        paths, addresses = plan
        reservation = None
        reserve = getattr(owner, "reserve_destination", None)
        if reserve is not None:
            paths, reservation = reserve(destination_key[0], plan)
        try:
            open_reserved_flow(destination_key, sender, payloads, paths, addresses, reservation)
        finally:
            if reservation is not None:
                owner.release_reservation(reservation)

    def open_reserved_flow(destination_key, sender, payloads, paths, addresses, reservation):
        for path in paths:
            if reservation is not None:
                reservation.move(path)
            errors = []
            for family, socktype, proto, _, destination in addresses:
                if not ((family == socket.AF_INET and path.ipv4_address) or
                        (family == socket.AF_INET6 and path.ipv6_address)):
                    continue
                if not control_alive():
                    return
                upstream = None
                try:
                    upstream = socket.socket(family, socktype, proto)
                    _bind_socket(upstream, path, family, destination=destination)
                    if reservation is not None and not owner.track_socket(upstream):
                        upstream.close()
                        return
                    upstream.setblocking(False)
                    upstream.connect(destination)
                    if reservation is None and not owner.track_socket(upstream, path):
                        upstream.close()
                        return
                    upstreams[upstream] = (sender, destination_key, path)
                    destinations[destination_key] = upstream
                    selector.register(upstream, selectors.EVENT_READ)
                    for payload in payloads:
                        if not control_alive():
                            dispose(upstream)
                            return
                        sent = upstream.send(payload)
                        owner.record_transfer(path, upload=sent)
                        last_active[upstream] = time.monotonic()
                    if reservation is not None and not owner.track_socket(
                        upstream, path, reservation=reservation
                    ):
                        dispose(upstream)
                        return
                    return
                except OSError as exc:
                    errors.append(str(exc))
                    if upstream is not None:
                        dispose(upstream)
            failure = getattr(owner, "record_failure", None)
            if failure is not None:
                failure(path, "; ".join(errors) or "No compatible UDP address for this adapter.")

    try:
        if owner.stop_event.is_set():
            raise OSError("Engine stopped before UDP association setup.")
        peer_host = client.getpeername()[0]
        peer_address = ipaddress.ip_address(peer_host)
        if type(requested_port) is not int or not 0 <= requested_port <= 65535:
            raise ValueError("Invalid UDP association client port.")
        requested_address = ipaddress.ip_address(requested_host)
        if not peer_address.is_loopback or (
            not requested_address.is_unspecified and requested_address != peer_address
        ):
            raise ValueError("UDP association client address does not match the TCP peer.")
        client_port = requested_port or None
        relay_family = socket.AF_INET6 if client.family == socket.AF_INET6 else socket.AF_INET
        relay = socket.socket(relay_family, socket.SOCK_DGRAM)
        relay.bind(("::1" if relay_family == socket.AF_INET6 else "127.0.0.1", 0))
        if not owner.track_socket(relay):
            raise OSError("Engine rejected the UDP relay socket.")
        relay.setblocking(False)
        selector.register(relay, selectors.EVENT_READ)
        client.sendall(b"\x05\x00\x00" + _address_header(relay_family, relay.getsockname()))
        replied = True
        client.setblocking(False)
        selector.register(client, selectors.EVENT_READ)
        while not owner.stop_event.is_set():
            if not control_alive():
                return
            now = time.monotonic()
            for expired, last_used in tuple(last_active.items()):
                if now - last_used >= FLOW_IDLE_TIMEOUT:
                    dispose(expired)
            for destination_key, (_, _, _, created) in tuple(pending.items()):
                if now - created >= min(FLOW_IDLE_TIMEOUT, RESOLUTION_TIMEOUT):
                    remove_pending(destination_key)
            for key, _ in selector.select(POLL_INTERVAL):
                sock = key.fileobj
                if sock is client:
                    try:
                        if not client.recv(4096):
                            return
                    except BlockingIOError:
                        pass
                    except OSError:
                        return
                    continue
                try:
                    data, sender = sock.recvfrom(MAX_DATAGRAM_SIZE + 1)
                except BlockingIOError:
                    continue
                except OSError as exc:
                    if exc.errno in (errno.EMSGSIZE, 10040):
                        continue
                    if sock is relay:
                        return
                    dispose(sock)
                    continue
                if len(data) > MAX_DATAGRAM_SIZE:
                    continue
                if sock is relay:
                    if sender[0] != peer_host or (client_port is not None and sender[1] != client_port):
                        continue
                    parsed = _parse_packet(data)
                    if parsed is None:
                        continue
                    if client_port is None:
                        client_port = sender[1]
                    host, destination_port, payload = parsed
                    destination_key = (host, destination_port)
                    existing = destinations.get(destination_key)
                    if existing is not None:
                        try:
                            sent = existing.send(payload)
                            owner.record_transfer(upstreams[existing][2], upload=sent)
                            last_active[existing] = time.monotonic()
                        except OSError:
                            dispose(existing)
                        continue
                    queued = pending.get(destination_key)
                    if queued is not None:
                        payloads = queued[2]
                        if (len(payloads) < MAX_PENDING_DATAGRAMS and
                                pending_bytes + len(payload) <= MAX_PENDING_BYTES):
                            payloads.append(payload)
                            pending_bytes += len(payload)
                        continue
                    if (len(destinations) + len(pending) >= MAX_FLOWS or
                            len(pending) >= MAX_PENDING_FLOWS or
                            pending_bytes + len(payload) > MAX_PENDING_BYTES):
                        continue
                    job = _resolver_pool.submit(
                        lambda host=host, port=destination_port:
                        _resolve_destination(owner, client, host, port))
                    if job is not None:
                        pending[destination_key] = (job, sender, [payload], time.monotonic())
                        pending_bytes += len(payload)
                else:
                    last_active[sock] = time.monotonic()
                    owner.record_transfer(upstreams[sock][2], download=len(data))
                    recipient = upstreams[sock][0]
                    header = b"\x00\x00\x00" + _address_header(sock.family, sender)
                    if len(header) + len(data) > MAX_DATAGRAM_SIZE:
                        continue
                    try:
                        relay.sendto(header + data, recipient)
                    except OSError:
                        pass
            if not control_alive():
                return
            for destination_key, (job, _, _, _) in tuple(pending.items()):
                done, result = _resolver_pool.take_result(job)
                if done:
                    sender, payloads = remove_pending(destination_key)
                    if result is not None:
                        # Pool churn rejects this new flow, not the association's
                        # already-established datagram sockets.
                        with suppress(OSError):
                            open_flow(destination_key, sender, payloads, result)
    except (OSError, ValueError):
        if not replied:
            with suppress(OSError):
                client.sendall(b"\x05\x01\x00\x01" + b"\x00" * 6)
    finally:
        for destination_key in tuple(pending):
            remove_pending(destination_key)
        for sock in tuple(upstreams):
            dispose(sock)
        if relay is not None:
            dispose(relay)
        selector.close()
