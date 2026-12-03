"""Read-only interface discovery and source-bound egress health monitoring."""

from __future__ import annotations

from collections import deque
from dataclasses import replace
import errno
import ipaddress
import json
import math
import os
import select
import socket
import struct
import subprocess
import threading
import time

from proxy_engine import AdapterPath
from icmp_probe import ping_gateway


# Read-only NetTCPIP/NetAdapter queries: no routing, DNS, or adapter writes.
_SNAPSHOT_COMMAND = r"""
$ErrorActionPreference='Stop'; $ProgressPreference='SilentlyContinue';
[Console]::OutputEncoding=[System.Text.UTF8Encoding]::new($false);
$ips=@(Get-NetIPAddress -AddressState Preferred -ErrorAction SilentlyContinue |
    Where-Object {-not $_.SkipAsSource});
$routes=@(Get-NetRoute -DestinationPrefix @('0.0.0.0/0','::/0') -ErrorAction SilentlyContinue);
$interfaces=@(Get-NetIPInterface -ErrorAction SilentlyContinue);
$adapters=@(Get-NetAdapter -IncludeHidden | ForEach-Object {
    $n=$_;
    $v4=@($ips | Where-Object {$_.InterfaceIndex -eq $n.ifIndex -and $_.AddressFamily -eq 'IPv4'} |
        Select-Object -ExpandProperty IPAddress);
    $v6=@($ips | Where-Object {$_.InterfaceIndex -eq $n.ifIndex -and $_.AddressFamily -eq 'IPv6'} |
        Select-Object -ExpandProperty IPAddress);
    $r4=$routes | Where-Object {$_.InterfaceIndex -eq $n.ifIndex -and $_.DestinationPrefix -eq '0.0.0.0/0'} |
        Sort-Object @{Expression={[int]$_.RouteMetric+[int]$_.InterfaceMetric}} | Select-Object -First 1;
    $r6=$routes | Where-Object {$_.InterfaceIndex -eq $n.ifIndex -and $_.DestinationPrefix -eq '::/0'} |
        Sort-Object @{Expression={[int]$_.RouteMetric+[int]$_.InterfaceMetric}} | Select-Object -First 1;
    $i4=$interfaces | Where-Object {$_.InterfaceIndex -eq $n.ifIndex -and $_.AddressFamily -eq 'IPv4'} |
        Select-Object -First 1;
    $i6=$interfaces | Where-Object {$_.InterfaceIndex -eq $n.ifIndex -and $_.AddressFamily -eq 'IPv6'} |
        Select-Object -First 1;
    $v6source=@($v6 | Where-Object {$_ -notlike 'fe80:*' -and $_ -ne '::1'});
    $primary=$(if($r4){$r4}else{$r6});
    [pscustomobject]@{
        Name=$n.Name; InterfaceDescription=$n.InterfaceDescription; Status=[string]$n.Status;
        LinkSpeed=$n.LinkSpeed; ifIndex=$n.ifIndex; HardwareInterface=[bool]$n.HardwareInterface;
        IPv4Address=[string]($v4 | Select-Object -First 1);
        IPv4Gateway=$(if($r4){[string]$r4.NextHop}else{''});
        IPv6Address=[string]($v6source | Select-Object -First 1);
        IPv6Gateway=$(if($r6){[string]$r6.NextHop}else{''});
        IPv4Addresses=$v4; IPv6Addresses=$v6; IPv6InterfaceIndex=$n.ifIndex;
        LinkSpeedMbps=([math]::Max([double]$n.ReceiveLinkSpeed,[double]$n.TransmitLinkSpeed)/1000000);
        InterfaceMetric=$(if($primary){[int]$primary.InterfaceMetric}else{0});
        RouteMetric=$(if($primary){[int]$primary.RouteMetric}else{0});
        IPv4InterfaceMetric=$(if($i4){[int]$i4.InterfaceMetric}else{0});
        IPv6InterfaceMetric=$(if($i6){[int]$i6.InterfaceMetric}else{0});
        IPv4RouteMetric=$(if($r4){[int]$r4.RouteMetric}else{0});
        IPv6RouteMetric=$(if($r6){[int]$r6.RouteMetric}else{0})
    }
});
$stats=@(Get-NetAdapterStatistics -IncludeHidden -ErrorAction SilentlyContinue |
    Select-Object Name,ReceivedBytes,SentBytes);
[pscustomobject]@{adapters=$adapters;stats=$stats} | ConvertTo-Json -Depth 5 -Compress
"""


def get_network_snapshot() -> tuple[list[dict], list[dict]]:
    """Return adapter rows and byte counters using bounded, read-only PowerShell.

    This synchronous discovery belongs on a caller's worker, not the UI thread.
    A command/JSON failure returns empty lists, never fabricated usable paths.
    """
    executable = os.path.join(
        os.environ.get("SystemRoot", r"C:\Windows"),
        "System32", "WindowsPowerShell", "v1.0", "powershell.exe",
    )
    try:
        completed = subprocess.run(
            [executable, "-NoProfile", "-NonInteractive", "-Command", _SNAPSHOT_COMMAND],
            capture_output=True, text=True, encoding="utf-8-sig", errors="replace", timeout=12,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except (OSError, subprocess.SubprocessError):
        return [], []
    if completed.returncode:
        return [], []
    try:
        data = json.loads(completed.stdout)
    except (TypeError, ValueError):
        return [], []
    if not isinstance(data, dict):
        return [], []
    adapters = _object_rows(data.get("adapters", []))
    for row in adapters:
        for key in ("IPv4Address", "IPv4Gateway", "IPv6Address", "IPv6Gateway"):
            if key in row and row[key] is None:
                row[key] = ""
        for key in ("IPv4Addresses", "IPv6Addresses"):
            if key in row and row[key] is None:
                row[key] = []
    return adapters, _object_rows(data.get("stats", []))


def _object_rows(value) -> list[dict]:
    if isinstance(value, dict):
        return [value]
    if isinstance(value, list):
        return [row for row in value if isinstance(row, dict)]
    return []


def _address(value, version: int, *, source: bool = False) -> str:
    if not isinstance(value, str):
        return ""
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return ""
    if address.version != version or address.is_multicast or address.is_loopback:
        return ""
    if version == 6 and address.ipv4_mapped is not None:
        return ""
    if source and (address.is_unspecified or address.is_link_local):
        return ""
    return value


def _interface_index(value) -> int:
    if isinstance(value, bool) or not isinstance(value, (int, str)):
        return 0
    try:
        index = int(value)
    except (TypeError, ValueError):
        return 0
    return index if 0 < index < 2**24 else 0


def _source_address(row: dict, version: int) -> str:
    values = row.get(f"IPv{version}Addresses", [])
    if not isinstance(values, (list, tuple)):
        values = []
    for value in [row.get(f"IPv{version}Address"), *values]:
        address = _address(value, version, source=True)
        if address:
            return address
    return ""


def _nonnegative_number(value) -> float:
    try:
        number = float(value)
    except (TypeError, ValueError, OverflowError):
        return 0.0
    return number if math.isfinite(number) and number >= 0 else 0.0


def paths_from_adapters(rows) -> list[AdapterPath]:
    """Convert active default-route adapters to source-bound egress paths."""
    if not isinstance(rows, (list, tuple)):
        return []
    paths = []
    for row in rows:
        if not isinstance(row, dict) or row.get("Status") != "Up":
            continue
        name = row.get("Name", "")
        if not isinstance(name, str) or not name or name.casefold().startswith("netfusion"):
            continue
        index = _interface_index(row.get("ifIndex"))
        address = _source_address(row, 4)
        gateway = _address(row.get("IPv4Gateway"), 4)
        ipv6_address = _source_address(row, 6)
        ipv6_gateway = _address(row.get("IPv6Gateway"), 6)
        if not (address and gateway):
            address = gateway = ""
        if not (ipv6_address and ipv6_gateway):
            ipv6_address = ipv6_gateway = ""
        if index and (address or ipv6_address):
            family = "IPv4" if address else "IPv6"
            paths.append(AdapterPath(
                name, index, address, gateway,
                ipv6_address=ipv6_address, ipv6_gateway=ipv6_gateway,
                ipv6_interface_index=_interface_index(row.get("IPv6InterfaceIndex")) or index,
                link_speed_mbps=_nonnegative_number(row.get("LinkSpeedMbps", 0)),
                metric=int(_nonnegative_number(row.get(f"{family}InterfaceMetric", row.get("InterfaceMetric", 0))))
                + int(_nonnegative_number(row.get(f"{family}RouteMetric", row.get("RouteMetric", 0)))),
                is_virtual=row.get("HardwareInterface") is not True,
                adapter_name=name,
            ))
    return paths


def probe_path(
    path: AdapterPath, *, family: int | None = None, timeout: float = 1.5,
    targets: list[tuple[str, int]] | None = None,
    stop_event: threading.Event | None = None,
) -> float | None:
    """Return source/index-bound TCP connect latency in ms, or None on failure.

    This is a TCP connectivity diagnostic, not ICMP ping or ICMP packet loss.
    """
    family = family or (socket.AF_INET if path.ipv4_address else socket.AF_INET6)
    if family not in (socket.AF_INET, socket.AF_INET6):
        return None
    source = path.ipv4_address if family == socket.AF_INET else getattr(path, "ipv6_address", "")
    index = path.interface_index if family == socket.AF_INET else (
        getattr(path, "ipv6_interface_index", 0) or path.interface_index
    )
    index = _interface_index(index)
    if not index or not isinstance(source, str) or not source:
        return None
    try:
        source_ip = ipaddress.ip_address(source)
    except ValueError:
        return None
    version = 4 if family == socket.AF_INET else 6
    if source_ip.version != version or source_ip.is_unspecified or source_ip.is_multicast:
        return None
    if family == socket.AF_INET:
        default_target = ("1.1.1.1", 443)
        source_tuple = (source, 0)
    else:
        default_target = ("2606:4700:4700::1111", 443)
        source_tuple = (source.split("%", 1)[0], 0, 0, index if source_ip.is_link_local else 0)
    target = (targets or [default_target])[0]
    try:
        target_ip = ipaddress.ip_address(target[0])
    except (ValueError, TypeError, IndexError):
        return None
    if target_ip.version != version:
        return None
    with socket.socket(family, socket.SOCK_STREAM) as sock:
        try:
            sock.setblocking(False)
            if family == socket.AF_INET:
                sock.setsockopt(socket.IPPROTO_IP, getattr(socket, "IP_UNICAST_IF", 31),
                                struct.pack("!I", index))
            else:
                sock.setsockopt(socket.IPPROTO_IPV6, getattr(socket, "IPV6_UNICAST_IF", 31), index)
            sock.bind(source_tuple)
            started = time.monotonic()
            result = sock.connect_ex(target)
            if result == 0:
                return (time.monotonic() - started) * 1000
            pending = {errno.EINPROGRESS, errno.EWOULDBLOCK, errno.EALREADY, 10035, 10036, 10037}
            if result not in pending:
                return None
            deadline = started + timeout
            while time.monotonic() < deadline:
                if stop_event is not None and stop_event.is_set():
                    return None
                remaining = deadline - time.monotonic()
                _, writable, exceptional = select.select([], [sock], [sock], min(0.05, max(0, remaining)))
                if writable or exceptional:
                    if sock.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR) == 0:
                        return (time.monotonic() - started) * 1000
                    return None
            return None
        except OSError:
            return None


class HealthMonitor:
    """Maintain eligibility for new flows without touching any data sockets."""

    def __init__(self, interval=5, failure_threshold=3, recovery_threshold=2, *,
                 probe=None, probe_timeout=1.5, history_size=20, max_workers=4,
                 ping=None):
        # Explicit caps keep bad configuration from spinning or growing the pool.
        for name, value, upper in (
            ("max_workers", max_workers, 32), ("history_size", history_size, 10000),
            ("failure_threshold", failure_threshold, 10000),
            ("recovery_threshold", recovery_threshold, 10000),
        ):
            if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= upper:
                raise ValueError(f"{name} must be an integer in [1, {upper}]")
        for name, value, upper in (("interval", interval, 3600), ("probe_timeout", probe_timeout, 30)):
            if (isinstance(value, bool) or not isinstance(value, (int, float))
                    or not 0 < value <= upper):
                raise ValueError(f"{name} must be numeric and in (0, {upper}] seconds")
        self.interval = interval
        self.failure_threshold = failure_threshold
        self.recovery_threshold = recovery_threshold
        self.probe_timeout = probe_timeout
        self.history_size = history_size
        self.max_workers = max_workers
        self._probe = probe or probe_path
        # Custom TCP probes stay network-free unless a ping is explicitly supplied.
        self._ping = ping if ping is not None else (ping_gateway if probe is None else None)
        self._lock = threading.RLock()
        self._condition = threading.Condition(self._lock)
        self._stop_event = threading.Event()
        self._threads = []
        self._paths = {}
        self._states = {}

    @staticmethod
    def _identity(path: AdapterPath, family: int) -> tuple:
        if family == socket.AF_INET:
            return path.interface_index, path.ipv4_address, path.gateway
        return (getattr(path, "ipv6_interface_index", 0) or path.interface_index,
                getattr(path, "ipv6_address", ""), getattr(path, "ipv6_gateway", ""))

    def update_paths(self, paths) -> None:
        with self._lock:
            previous_paths = self._paths
            self._paths = {path.interface_index: path for path in paths}
            self._states = {
                index: {
                    family: (
                        self._states.get(index, {}).get(family)
                        if index in previous_paths and self._identity(previous_paths[index], family) == self._identity(path, family)
                        else None
                    ) or {"eligible": True, "attempts": deque(maxlen=self.history_size),
                          "ping_attempts": deque(maxlen=self.history_size), "ping_total": 0,
                          "failures": 0, "successes": 0, "total": 0,
                          "busy": False, "next_probe_at": 0.0}
                    for family, address in (
                        (socket.AF_INET, path.ipv4_address),
                        (socket.AF_INET6, getattr(path, "ipv6_address", "")),
                    ) if address
                }
                for index, path in self._paths.items()
            }
            self._condition.notify_all()

    def start(self) -> None:
        with self._condition:
            if any(thread.is_alive() for thread in self._threads):
                return
            self._stop_event.clear()
            self._threads = []
            for worker in range(self.max_workers):
                thread = threading.Thread(
                    target=self._worker, name=f"NetFusionHealth-{id(self):x}-{worker}", daemon=True,
                )
                thread.start()
                self._threads.append(thread)

    def stop(self) -> None:
        with self._condition:
            self._stop_event.set()
            self._condition.notify_all()
            threads = tuple(self._threads)
        deadline = time.monotonic() + self.probe_timeout + 0.5
        for thread in threads:
            thread.join(timeout=max(0, deadline - time.monotonic()))

    def _worker(self) -> None:
        while True:
            with self._condition:
                while not self._stop_event.is_set():
                    now = time.monotonic()
                    tasks = [
                        (index, path, family, state)
                        for index, path in self._paths.items()
                        for family, state in self._states[index].items()
                        if not state["busy"]
                    ]
                    task = min(tasks, key=lambda item: item[3]["next_probe_at"], default=None)
                    if task is not None and task[3]["next_probe_at"] <= now:
                        task[3]["busy"] = True
                        break
                    wait = max(0, task[3]["next_probe_at"] - now) if task is not None else None
                    self._condition.wait(wait)
                if self._stop_event.is_set():
                    return
            index, path, family, state = task
            ping_result = None
            gateway = path.gateway if family == socket.AF_INET else getattr(path, "ipv6_gateway", "")
            try:
                gateway_ip = ipaddress.ip_address(gateway)
                ping_enabled = (self._ping is not None and not gateway_ip.is_unspecified
                                and not gateway_ip.is_multicast
                                and gateway_ip.version == (4 if family == socket.AF_INET else 6))
            except ValueError:
                ping_enabled = False
            if ping_enabled:
                try:
                    ping_result = self._ping(path, family=family,
                                             timeout=min(.5, self.probe_timeout),
                                             stop_event=self._stop_event)
                except Exception:
                    ping_result = None
                ping_result = self._valid_latency(ping_result)
            result = None
            if not self._stop_event.is_set():
                try:
                    result = self._probe(path, family=family, timeout=self.probe_timeout,
                                         stop_event=self._stop_event)
                except Exception:
                    result = None
            result = self._valid_latency(result)
            with self._condition:
                state["busy"] = False
                state["next_probe_at"] = time.monotonic() + self.interval
                if self._stop_event.is_set():
                    self._condition.notify_all()
                    return
                if self._states.get(index, {}).get(family) is state:
                    if ping_enabled:
                        state["ping_attempts"].append(ping_result)
                        state["ping_total"] += 1
                    state["attempts"].append(result)
                    state["total"] += 1
                    state["failures"] = state["failures"] + 1 if result is None else 0
                    state["successes"] = state["successes"] + 1 if result is not None else 0
                    if state["failures"] >= self.failure_threshold:
                        state["eligible"] = False
                    elif state["successes"] >= self.recovery_threshold:
                        state["eligible"] = True
                self._condition.notify_all()

    def healthy_paths(self) -> list[AdapterPath]:
        with self._lock:
            result = []
            for index, path in self._paths.items():
                families = self._states[index]
                if not any(state["eligible"] for state in families.values()):
                    continue
                changes = {}
                if socket.AF_INET in families and not families[socket.AF_INET]["eligible"]:
                    changes.update(ipv4_address="", gateway="")
                if socket.AF_INET6 in families and not families[socket.AF_INET6]["eligible"]:
                    changes.update(ipv6_address="", ipv6_gateway="", ipv6_interface_index=0)
                result.append(replace(path, **changes) if changes else path)
            return result

    @staticmethod
    def _valid_latency(result):
        if (isinstance(result, bool) or not isinstance(result, (int, float))
                or not math.isfinite(result) or result < 0):
            return None
        return result

    @staticmethod
    def _state_snapshot(state) -> dict:
        attempts = state["attempts"]
        successes = [value for value in attempts if value is not None]
        pings = state.get("ping_attempts", [])
        ping_successes = [value for value in pings if value is not None]
        health = "unknown" if not attempts else (
            "unhealthy" if not state["eligible"] else "degraded" if state["failures"] else "healthy"
        )
        return {
            "health": health,
            "healthy": state["eligible"],
            "latency_ms": sum(successes) / len(successes) if successes else None,
            "loss_percent": attempts.count(None) / len(attempts) * 100 if attempts else None,
            "gateway_latency_ms": sum(ping_successes) / len(ping_successes) if ping_successes else None,
            "packet_loss_percent": pings.count(None) / len(pings) * 100 if pings else None,
            "ping_samples": len(pings),
            "ping_probes_total": state.get("ping_total", len(pings)),
            "message": "TCP connect latency / TCP probe failure rate; " + health
                       + "; gateway ICMP ping loss may include firewall blocking or local probe errors",
            "samples": len(attempts),
            "probes_total": state.get("total", len(attempts)),
        }

    def snapshot(self) -> dict:
        with self._lock:
            result = {}
            for index, states in self._states.items():
                families = {
                    "ipv4" if family == socket.AF_INET else "ipv6": self._state_snapshot(state)
                    for family, state in states.items()
                }
                usable = any(state["eligible"] for state in states.values())
                health = "unhealthy" if not usable else (
                    "degraded" if any(row["health"] in ("unhealthy", "degraded") for row in families.values())
                    else "unknown" if any(row["health"] == "unknown" for row in families.values()) else "healthy"
                )
                summary = self._state_snapshot({
                    "attempts": [value for state in states.values() for value in state["attempts"]],
                    "ping_attempts": [value for state in states.values() for value in state["ping_attempts"]],
                    "ping_total": sum(state["ping_total"] for state in states.values()),
                    "eligible": usable, "failures": 0,
                    "total": sum(state["total"] for state in states.values()),
                })
                summary.update(health=health, healthy=usable, families=families,
                               message="TCP connect latency / TCP probe failure rate; " + health
                                       + "; gateway ICMP ping loss may include firewall blocking or local probe errors")
                result[index] = summary
            return result
