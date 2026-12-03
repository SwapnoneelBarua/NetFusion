"""Read-only Windows IP Helper gateway ICMP echo (no raw sockets/admin).

Synchronous requests use NULL event/callback and own their handle/buffers.
API/structure layouts: Microsoft icmpapi.h / ipexport.h documentation:
https://learn.microsoft.com/en-us/windows/win32/api/icmpapi/nf-icmpapi-icmpsendecho2ex
https://learn.microsoft.com/en-us/windows/win32/api/ipexport/ns-ipexport-icmp_echo_reply32
https://learn.microsoft.com/en-us/windows/win32/api/ipexport/ns-ipexport-ip_option_information32
https://learn.microsoft.com/en-us/windows/win32/api/icmpapi/nf-icmpapi-icmp6sendecho2
https://learn.microsoft.com/en-us/windows/win32/api/ipexport/ns-ipexport-icmpv6_echo_reply_lh
https://learn.microsoft.com/en-us/windows/win32/api/ipexport/ns-ipexport-ipv6_address_ex
https://learn.microsoft.com/en-us/windows/win32/api/ws2ipdef/ns-ws2ipdef-sockaddr_in6_lh
"""

from __future__ import annotations

import ctypes
from functools import lru_cache
import ipaddress
import math
import os
import socket


_DWORD = ctypes.c_uint32
_WORD = ctypes.c_uint16
_HANDLE = ctypes.c_void_p


class _IP_OPTION_INFORMATION32(ctypes.Structure):
    _fields_ = [("Ttl", ctypes.c_ubyte), ("Tos", ctypes.c_ubyte),
                ("Flags", ctypes.c_ubyte), ("OptionsSize", ctypes.c_ubyte),
                ("OptionsData", _DWORD)]


class _ICMP_ECHO_REPLY32(ctypes.Structure):
    # The documented reply format on Win64 uses POINTER_32, not c_void_p.
    _fields_ = [("Address", _DWORD), ("Status", _DWORD), ("RoundTripTime", _DWORD),
                ("DataSize", _WORD), ("Reserved", _WORD), ("Data", _DWORD),
                ("Options", _IP_OPTION_INFORMATION32)]


class _SOCKADDR_IN6(ctypes.Structure):
    _fields_ = [("sin6_family", _WORD), ("sin6_port", _WORD),
                ("sin6_flowinfo", _DWORD), ("sin6_addr", ctypes.c_ubyte * 16),
                ("sin6_scope_id", _DWORD)]


class _IPV6_ADDRESS_EX(ctypes.Structure):
    _fields_ = [("sin6_port", _WORD), ("sin6_flowinfo", _DWORD),
                ("sin6_addr", _WORD * 8), ("sin6_scope_id", _DWORD)]


class _ICMPV6_ECHO_REPLY(ctypes.Structure):
    _fields_ = [("Address", _IPV6_ADDRESS_EX), ("Status", _DWORD),
                ("RoundTripTime", _DWORD)]


@lru_cache(maxsize=1)
def _load_api():
    if os.name != "nt":
        raise OSError("Windows ICMP API unavailable")
    dll = ctypes.WinDLL(os.path.join(os.environ.get("SystemRoot", r"C:\Windows"),
                                   "System32", "iphlpapi.dll"), use_last_error=True)
    dll.IcmpCreateFile.argtypes = []
    dll.IcmpCreateFile.restype = _HANDLE
    dll.IcmpCloseHandle.argtypes = [_HANDLE]
    dll.IcmpCloseHandle.restype = ctypes.c_int32  # BOOL, not C bool
    dll.IcmpSendEcho2Ex.argtypes = [
        _HANDLE, _HANDLE, ctypes.c_void_p, ctypes.c_void_p, _DWORD, _DWORD,
        ctypes.c_void_p, _WORD, ctypes.POINTER(_IP_OPTION_INFORMATION32),
        ctypes.c_void_p, _DWORD, _DWORD,
    ]
    dll.IcmpSendEcho2Ex.restype = _DWORD
    dll.Icmp6CreateFile.argtypes = []
    dll.Icmp6CreateFile.restype = _HANDLE
    dll.Icmp6SendEcho2.argtypes = [
        _HANDLE, _HANDLE, ctypes.c_void_p, ctypes.c_void_p,
        ctypes.POINTER(_SOCKADDR_IN6), ctypes.POINTER(_SOCKADDR_IN6),
        ctypes.c_void_p, _WORD, ctypes.POINTER(_IP_OPTION_INFORMATION32),
        ctypes.c_void_p, _DWORD, _DWORD,
    ]
    dll.Icmp6SendEcho2.restype = _DWORD
    return dll


def ping_gateway(path, family, timeout=.5, stop_event=None) -> float | None:
    """Return gateway ICMP round-trip milliseconds, or None for no success.

    A missing reply can mean filtering, not Internet failure. Source and gateway
    come from the selected path; no route, interface or adapter state is changed.
    """
    if (isinstance(timeout, bool) or not isinstance(timeout, (int, float))
            or not 0 < timeout <= .5):
        raise ValueError("timeout must be numeric and in (0, 0.5] seconds")
    timeout_ms = math.ceil(timeout * 1000)
    if stop_event is not None and stop_event.is_set():
        return None
    if family not in (socket.AF_INET, socket.AF_INET6):
        return None
    try:
        if family == socket.AF_INET:
            source = ipaddress.IPv4Address(path.ipv4_address)
            target = ipaddress.IPv4Address(path.gateway)
            index = path.interface_index
        else:
            source = ipaddress.IPv6Address(path.ipv6_address)
            target = ipaddress.IPv6Address(path.ipv6_gateway)
            index = getattr(path, "ipv6_interface_index", 0) or path.interface_index
    except (ValueError, AttributeError):
        return None
    if isinstance(index, bool) or not isinstance(index, int) or not 0 < index < 2**24:
        return None
    if any(address.is_unspecified or address.is_multicast for address in (source, target)):
        return None
    if family == socket.AF_INET6 and any(address.ipv4_mapped for address in (source, target)):
        return None
    try:
        api = _load_api()
        handle = api.IcmpCreateFile() if family == socket.AF_INET else api.Icmp6CreateFile()
        if handle in (None, 0, ctypes.c_void_p(-1).value):
            return None
        try:
            payload = ctypes.create_string_buffer(b"NetFusion gateway echo")
            # ICMP header + request data + ICMP error + IO_STATUS_BLOCK room.
            reply_type = _ICMP_ECHO_REPLY32 if family == socket.AF_INET else _ICMPV6_ECHO_REPLY
            reply = ctypes.create_string_buffer(
                ctypes.sizeof(reply_type) + ctypes.sizeof(payload) + 8
                + 2 * ctypes.sizeof(ctypes.c_void_p) + 64
            )
            if family == socket.AF_INET:
                # IPAddr is a native uint32 whose MEMORY holds network-order bytes.
                src = _DWORD.from_buffer_copy(source.packed).value
                dst = _DWORD.from_buffer_copy(target.packed).value
                count = api.IcmpSendEcho2Ex(
                    handle, None, None, None, src, dst, payload, ctypes.sizeof(payload) - 1,
                    None, reply, ctypes.sizeof(reply), timeout_ms,
                )
            else:
                src = _SOCKADDR_IN6()
                dst = _SOCKADDR_IN6()
                for sockaddr, address in ((src, source), (dst, target)):
                    sockaddr.sin6_family = socket.AF_INET6
                    sockaddr.sin6_addr[:] = address.packed
                    # Zone index is a Windows interface index, not an IP address.
                    sockaddr.sin6_scope_id = index if address.is_link_local else 0
                count = api.Icmp6SendEcho2(
                    handle, None, None, None, ctypes.byref(src), ctypes.byref(dst),
                    payload, ctypes.sizeof(payload) - 1, None,
                    reply, ctypes.sizeof(reply), timeout_ms,
                )
            if stop_event is not None and stop_event.is_set():
                return None
            response = reply_type.from_buffer(reply)
            if count and response.Status == 0:
                return float(response.RoundTripTime)
            return None
        finally:
            api.IcmpCloseHandle(handle)
    except OSError:
        return None
