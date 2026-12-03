"""Validated split-tunnel rules shared by proxy routing and TUN configuration."""
from __future__ import annotations

import ipaddress
import ntpath
import threading
import time


DEFAULT_BYPASS_SUBNETS = (
    "127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
    "169.254.0.0/16", "::1/128", "fe80::/10", "fc00::/7",
)


class ProcessResolver:
    """Identify the local process that opened a proxy connection, when permitted."""
    def __init__(self):
        self._lock = threading.Lock()
        self._sampled_at = 0.0
        self._connections = {}

    def process_for_connection(self, client_address, proxy_address) -> str | None:
        import psutil
        key = (tuple(client_address[:2]), tuple(proxy_address[:2]))
        try:
            with self._lock:
                now = time.monotonic()
                if now - self._sampled_at > 0.5 or key not in self._connections:
                    self._connections = {
                        (tuple(connection.laddr), tuple(connection.raddr)): connection.pid
                        for connection in psutil.net_connections(kind="tcp")
                        if connection.laddr and connection.raddr and connection.pid
                    }
                    self._sampled_at = now
                pid = self._connections.get(key)
            if pid is None:
                return None
            process = psutil.Process(pid)
            try:
                return process.exe()
            except psutil.AccessDenied:
                return process.name()
        except (psutil.Error, OSError):
            return None


class BypassRules:
    def __init__(self, subnets=None, processes=None):
        self.processes = tuple(processes or ())
        for name in self.processes:
            if not isinstance(name, str) or not name or name.strip() != name or ntpath.basename(name) != name or not name.casefold().endswith(".exe") or any(char in name for char in '<>:"/\\|?*'):
                raise ValueError("Use exact executable names such as game.exe, one per line; paths and wildcards are not supported.")
        self._process_names = {ntpath.basename(name).casefold() for name in self.processes}
        self.subnets = tuple(DEFAULT_BYPASS_SUBNETS if subnets is None else subnets)
        self._networks = tuple(ipaddress.ip_network(text, strict=True) for text in self.subnets)

    def should_bypass(self, host: str, *, process: str | None = None, resolved_addresses=()) -> bool:
        if process and ntpath.basename(process).casefold() in self._process_names:
            return True
        for text in (host, *resolved_addresses):
            try:
                address = ipaddress.ip_address(str(text).split("%", 1)[0])
            except ValueError:
                continue
            if any(address.version == network.version and address in network for network in self._networks):
                return True
        return False
