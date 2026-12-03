"""Native Windows ICMP tests; loopback only unless live probes are explicit."""

import ctypes
import importlib
import importlib.util
import os
from pathlib import Path
import socket
import sys
import threading
import time
from unittest.mock import patch

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from proxy_engine import AdapterPath


def module():
    assert importlib.util.find_spec("icmp_probe") is not None, "Windows gateway ping implementation is missing"
    return importlib.import_module("icmp_probe")


@pytest.mark.skipif(os.name != "nt", reason="Windows IP Helper API")
def test_ipv4_native_loopback_echo_uses_an_explicit_source():
    # Unlike TCP bind, Windows ICMP rejects unassigned 127.0.0.2 (error 1214).
    path = AdapterPath("loopback ICMP", 1, "127.0.0.1", "127.0.0.1")
    latency = module().ping_gateway(path, socket.AF_INET)
    assert isinstance(latency, float)
    assert latency >= 0


@pytest.mark.parametrize("timeout", [0, -1, .501, float("nan"), float("inf"), True, None, ".5"])
def test_unbounded_or_non_numeric_ping_timeout_is_rejected_before_native_call(timeout):
    probe = module()
    with patch.object(probe, "_load_api") as loader:
        with pytest.raises(ValueError, match="timeout"):
            probe.ping_gateway(AdapterPath("test", 6, "192.0.2.10", "192.0.2.1"),
                               socket.AF_INET, timeout=timeout)
        loader.assert_not_called()


@pytest.mark.skipif(os.name != "nt", reason="Windows IP Helper API")
def test_ipv6_native_loopback_echo_uses_zero_scope():
    path = AdapterPath("IPv6 loopback ICMP", 1, "", "", ipv6_address="::1",
                       ipv6_gateway="::1", ipv6_interface_index=1)
    latency = module().ping_gateway(path, socket.AF_INET6)
    assert isinstance(latency, float)
    assert latency >= 0


@pytest.mark.parametrize("changes,family", [
    ({"interface_index": 0}, socket.AF_INET),
    ({"interface_index": True}, socket.AF_INET),
    ({"interface_index": 2**24}, socket.AF_INET),
    ({"ipv4_address": "0.0.0.0"}, socket.AF_INET),
    ({"gateway": "0.0.0.0"}, socket.AF_INET),
    ({"gateway": "224.0.0.1"}, socket.AF_INET),
    ({"ipv4_address": "224.0.0.1"}, socket.AF_INET),
    ({"ipv6_address": "::ffff:192.0.2.10", "ipv6_gateway": "fe80::1"}, socket.AF_INET6),
    ({"ipv6_address": "::", "ipv6_gateway": "fe80::1"}, socket.AF_INET6),
])
def test_invalid_source_gateway_or_interface_never_calls_native_api(changes, family):
    probe = module()
    values = dict(name="test", interface_index=6, ipv4_address="192.0.2.10", gateway="192.0.2.1")
    values.update(changes)
    with patch.object(probe, "_load_api") as loader:
        assert probe.ping_gateway(AdapterPath(**values), family) is None
        loader.assert_not_called()


class FakeAPI:
    """Documented reply-buffer fixtures; never reported as live measurements."""

    def __init__(self, probe, status=0, count=1, hook=None):
        from unittest.mock import Mock
        self.handle = 0x123456789ABC
        self.IcmpCreateFile = Mock(return_value=self.handle)
        self.Icmp6CreateFile = Mock(return_value=self.handle)
        self.IcmpCloseHandle = Mock(return_value=1)
        self.status, self.count, self.hook = status, count, hook
        self.probe = probe
        self.IcmpSendEcho2Ex = Mock(side_effect=lambda *args: self.reply(False, args))
        self.Icmp6SendEcho2 = Mock(side_effect=lambda *args: self.reply(True, args))

    def reply(self, ipv6, args):
        response_type = self.probe._ICMPV6_ECHO_REPLY if ipv6 else self.probe._ICMP_ECHO_REPLY32
        response = response_type.from_buffer(args[9])
        response.Status = self.status
        response.RoundTripTime = 7
        if self.hook:
            self.hook(args)
        return self.count


def test_cancelled_inflight_echo_discards_reply_and_closes_its_own_handle():
    probe = module()
    stop = threading.Event()
    api = FakeAPI(probe, hook=lambda args: stop.set())
    with patch.object(probe, "_load_api", return_value=api):
        result = probe.ping_gateway(AdapterPath("test", 6, "192.0.2.10", "192.0.2.1"),
                                    socket.AF_INET, stop_event=stop)
    assert result is None
    api.IcmpCloseHandle.assert_called_once_with(api.handle)


@pytest.mark.skipif(os.name != "nt", reason="Windows IP Helper prototypes")
def test_native_prototypes_keep_handle_pointers_and_integer_widths():
    probe = module()
    api = probe._load_api()
    assert ctypes.sizeof(api.IcmpCreateFile.restype) == ctypes.sizeof(ctypes.c_void_p)
    assert api.IcmpCreateFile.argtypes == []
    assert api.Icmp6CreateFile.argtypes == []
    assert api.Icmp6CreateFile.restype is ctypes.c_void_p
    assert api.IcmpCloseHandle.argtypes == [ctypes.c_void_p]
    assert ctypes.sizeof(api.IcmpCloseHandle.restype) == 4
    for method in (api.IcmpSendEcho2Ex, api.Icmp6SendEcho2):
        assert len(method.argtypes) == 12
        assert method.argtypes[:4] == [ctypes.c_void_p] * 4
        assert method.argtypes[7] is ctypes.c_uint16
        assert method.argtypes[10:] == [ctypes.c_uint32, ctypes.c_uint32]
        assert method.restype is ctypes.c_uint32
    assert api.IcmpSendEcho2Ex.argtypes[4:6] == [ctypes.c_uint32] * 2
    assert api.Icmp6SendEcho2.argtypes[4:6] == [ctypes.POINTER(probe._SOCKADDR_IN6)] * 2
    assert ctypes.sizeof(probe._IP_OPTION_INFORMATION32) == 8
    assert ctypes.sizeof(probe._ICMP_ECHO_REPLY32) == 28
    assert probe._ICMP_ECHO_REPLY32.RoundTripTime.offset == 8
    assert ctypes.sizeof(probe._SOCKADDR_IN6) == 28
    assert probe._SOCKADDR_IN6.sin6_addr.offset == 8
    assert probe._SOCKADDR_IN6.sin6_scope_id.offset == 24
    assert ctypes.sizeof(probe._IPV6_ADDRESS_EX) == 28
    assert ctypes.sizeof(probe._ICMPV6_ECHO_REPLY) == 36
    assert probe._ICMPV6_ECHO_REPLY.Status.offset == 28
    assert probe._ICMPV6_ECHO_REPLY.RoundTripTime.offset == 32


def test_ipv4_request_has_network_order_address_bytes_and_synchronous_parameters():
    probe = module()
    api = FakeAPI(probe)
    path = AdapterPath("test", 6, "192.0.2.10", "192.0.2.1")
    with patch.object(probe, "_load_api", return_value=api):
        assert probe.ping_gateway(path, socket.AF_INET, timeout=.0001) == 7.0
    args = api.IcmpSendEcho2Ex.call_args.args
    assert args[0] == api.handle  # Not truncated to DWORD on Win64.
    assert args[1:4] == (None, None, None)
    assert bytes(ctypes.c_uint32(args[4])) == socket.inet_aton(path.ipv4_address)
    assert bytes(ctypes.c_uint32(args[5])) == socket.inet_aton(path.gateway)
    assert args[8] is None
    assert args[11] == 1  # Round a positive sub-millisecond timeout up, never zero.
    assert args[10] >= ctypes.sizeof(probe._ICMP_ECHO_REPLY32) + args[7] + 8 + 2 * ctypes.sizeof(ctypes.c_void_p)
    api.IcmpCloseHandle.assert_called_once_with(api.handle)


@pytest.mark.parametrize("source,target,index,source_scope,target_scope", [
    ("2001:db8::10", "fe80::1", 16, 0, 16),
    ("fe80::10%16", "fe80::1%16", 16, 16, 16),
    ("::1", "::1", 1, 0, 0),
])
def test_ipv6_request_scopes_pin_only_link_local_addresses(source, target, index, source_scope, target_scope):
    probe = module()
    api = FakeAPI(probe)
    captured = []

    def record(args):
        captured.extend(probe._SOCKADDR_IN6.from_buffer_copy(
            ctypes.string_at(pointer, ctypes.sizeof(probe._SOCKADDR_IN6)))
                        for pointer in args[4:6])

    api.hook = record
    path = AdapterPath("v6", 6, "", "", ipv6_address=source, ipv6_gateway=target,
                       ipv6_interface_index=index)
    with patch.object(probe, "_load_api", return_value=api):
        assert probe.ping_gateway(path, socket.AF_INET6) == 7.0
    for sockaddr, address, scope in zip(captured, (source, target), (source_scope, target_scope)):
        assert sockaddr.sin6_family == socket.AF_INET6
        assert sockaddr.sin6_port == 0
        assert sockaddr.sin6_flowinfo == 0
        assert bytes(sockaddr.sin6_addr) == socket.inet_pton(socket.AF_INET6, address.split("%", 1)[0])
        assert sockaddr.sin6_scope_id == scope
    assert api.Icmp6SendEcho2.call_args.args[1:4] == (None, None, None)
    assert api.Icmp6SendEcho2.call_args.args[11] == 500
    api.IcmpSendEcho2Ex.assert_not_called()
    api.IcmpCloseHandle.assert_called_once_with(api.handle)


@pytest.mark.parametrize("family", [socket.AF_INET, socket.AF_INET6])
@pytest.mark.parametrize("status,count", [(11010, 1), (11003, 1), (0, 0)])
def test_timeout_unreachable_and_zero_reply_count_are_not_success(family, status, count):
    probe = module()
    api = FakeAPI(probe, status=status, count=count)
    path = AdapterPath("test", 6, "192.0.2.10", "192.0.2.1", ipv6_address="2001:db8::10",
                       ipv6_gateway="fe80::1", ipv6_interface_index=6)
    with patch.object(probe, "_load_api", return_value=api):
        assert probe.ping_gateway(path, family) is None
    api.IcmpCloseHandle.assert_called_once_with(api.handle)


def test_precancelled_request_never_loads_native_api():
    probe = module()
    stop = threading.Event()
    stop.set()
    with patch.object(probe, "_load_api") as loader:
        assert probe.ping_gateway(AdapterPath("test", 6, "192.0.2.10", "192.0.2.1"),
                                  socket.AF_INET, stop_event=stop) is None
    loader.assert_not_called()


def test_unavailable_windows_api_returns_no_measurement():
    probe = module()
    with patch.object(probe, "_load_api", side_effect=OSError("Unavailable")):
        assert probe.ping_gateway(AdapterPath("test", 6, "192.0.2.10", "192.0.2.1"), socket.AF_INET) is None


@pytest.mark.parametrize("handle", [None, 0, ctypes.c_void_p(-1).value])
def test_failed_native_handle_is_not_used_or_closed(handle):
    probe = module()
    api = FakeAPI(probe)
    api.IcmpCreateFile.return_value = handle
    with patch.object(probe, "_load_api", return_value=api):
        assert probe.ping_gateway(AdapterPath("test", 6, "192.0.2.10", "192.0.2.1"), socket.AF_INET) is None
    api.IcmpSendEcho2Ex.assert_not_called()
    api.IcmpCloseHandle.assert_not_called()
