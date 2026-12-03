"""Generate and supervise a separately licensed Windows sing-box/Wintun runtime.

Only explicit start() can activate TUN. Config construction and runtime_status()
are read-only; importing this module never installs a driver or requests UAC.
"""
from __future__ import annotations

from dataclasses import dataclass
from collections import deque
import ctypes
from ctypes import wintypes
import hashlib
import ipaddress
import json
import ntpath
import os
from pathlib import Path
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

from routing_rules import BypassRules

TUN_INTERFACE_NAME = 'NetFusion-TUN'
TUN_ADDRESSES = ('172.30.251.1/30', 'fd7e:6e66:7573::1/126')
TUN_ROUTE_EXCLUSIONS = ('127.0.0.0/8', '::1/128')


@dataclass(frozen=True)
class _CapturedPrimary:
    name: str
    adapter_name: str
    interface_index: int
    ipv4_address: str
    gateway: str
    ipv6_address: str = ''
    ipv6_gateway: str = ''
    ipv6_interface_index: int = 0


def _capture_primary(path) -> _CapturedPrimary:
    try:
        interface = getattr(path, 'adapter_name', '') or path.name
        if (not isinstance(interface, str) or not interface or not interface.isprintable()
                or getattr(path, 'is_virtual', False) or interface.casefold() == TUN_INTERFACE_NAME.casefold()
                or type(path.interface_index) is not int or path.interface_index <= 0):
            raise ValueError('Primary must be a captured physical Windows interface')
        if path.ipv4_address or path.gateway:
            ipv4 = ipaddress.IPv4Address(path.ipv4_address)
            gateway = ipaddress.IPv4Address(path.gateway)
            if ipv4.is_unspecified or ipv4.is_loopback or ipv4.is_multicast or gateway.is_unspecified:
                raise ValueError('Primary needs usable captured IPv4 source and gateway')
        ipv6 = getattr(path, 'ipv6_address', '')
        if ipv6:
            index6 = getattr(path, 'ipv6_interface_index', 0)
            if not isinstance(ipv6, str) or '%' in ipv6 or type(index6) is not int or index6 <= 0:
                raise ValueError('Primary IPv6 requires an unscoped source and a captured interface index')
            source6 = ipaddress.IPv6Address(ipv6)
            if (not source6.is_global or source6.is_unspecified or source6.is_loopback
                    or source6.is_multicast or source6.ipv4_mapped is not None):
                raise ValueError('Primary needs a usable captured global IPv6 source')
            gateway6 = getattr(path, 'ipv6_gateway', '')
            if not isinstance(gateway6, str) or not gateway6 or '%' in gateway6:
                raise ValueError('Primary IPv6 needs a usable captured unscoped gateway')
            gateway_address6 = ipaddress.IPv6Address(gateway6)
            if (gateway_address6.is_unspecified or gateway_address6.is_loopback
                    or gateway_address6.is_multicast or gateway_address6.ipv4_mapped is not None):
                raise ValueError('Primary IPv6 needs a usable captured gateway')
        if not path.ipv4_address and not ipv6:
            raise ValueError('Primary needs a usable captured IPv4 or IPv6 source and gateway')
        return _CapturedPrimary(path.name, interface, path.interface_index,
                                path.ipv4_address, path.gateway, ipv6,
                                getattr(path, 'ipv6_gateway', ''), getattr(path, 'ipv6_interface_index', 0))
    except (AttributeError, TypeError, ValueError) as error:
        raise ValueError(f'Invalid primary path: {error}') from error


def _validated_socks(address) -> tuple[str, int]:
    try:
        host, port = address
        if not isinstance(host, str) or '%' in host or not ipaddress.ip_address(host).is_loopback:
            raise ValueError('the server must be a literal loopback IP')
        if type(port) is not int or not 1 <= port <= 65535:
            raise ValueError('the port must be an integer in 1..65535')
        return host, port
    except (TypeError, ValueError) as error:
        raise ValueError(f'Invalid local SOCKS5 endpoint: {error}') from error


def build_tun_config(primary_path, socks_address=('127.0.0.1', 10800),
                     bypass_subnets=None, bypass_processes=None) -> dict:
    """Build a configuration for pinned sing-box 1.12.12 (TCP and SOCKS5 UDP)."""
    primary = _capture_primary(primary_path)
    socks_address = _validated_socks(socks_address)
    policy = BypassRules(bypass_subnets, bypass_processes)
    bypass_subnets, bypass_processes = policy.subnets, policy.processes
    interface = primary.adapter_name
    direct = {'type': 'direct', 'tag': 'primary',
              'domain_resolver': {'server': 'dns-primary',
                                  'strategy': 'ipv6_only' if not primary.ipv4_address else 'prefer_ipv4' if primary.ipv6_address else 'ipv4_only'},
              'bind_interface': interface}
    if primary.ipv4_address:
        direct['inet4_bind_address'] = primary.ipv4_address
    if primary.ipv6_address:
        direct['inet6_bind_address'] = primary.ipv6_address
    aggregate = {'type': 'socks', 'tag': 'aggregate', 'server': socks_address[0],
                 'server_port': socks_address[1], 'version': '5'}
    if ipaddress.ip_address(socks_address[0]).version == 4:
        aggregate['inet4_bind_address'] = socks_address[0]
    else:
        aggregate['inet6_bind_address'] = socks_address[0]
    rules = [
        {'process_name': list(dict.fromkeys(['NetFusion.exe', 'python.exe', 'pythonw.exe', 'sing-box.exe', ntpath.basename(sys.executable)])),
         'action': 'route', 'outbound': 'primary'},
    ]
    if bypass_processes:
        rules.append({'process_name': list(bypass_processes), 'action': 'route', 'outbound': 'primary'})
    if bypass_subnets:
        rules.append({'ip_cidr': list(bypass_subnets), 'action': 'route', 'outbound': 'primary'})
    # Preserve the original DNS destination for bypass traffic (private DNS
    # included); only ordinary clients use the aggregation DoH resolver.
    rules.append({'port': [53], 'action': 'hijack-dns'})
    criteria = [{'process_name': rules[0]['process_name']}]
    if bypass_processes:
        criteria.append({'process_name': list(bypass_processes)})
    if bypass_subnets:
        criteria.append({'ip_cidr': list(bypass_subnets)})
    for family, source in ((4, primary.ipv4_address), (6, primary.ipv6_address)):
        if not source:
            # Missing inet*_bind_address would otherwise let the direct
            # outbound use an uncaptured OS source. Reject bypass DNS too;
            # ordinary DNS remains eligible for aggregation's dual-family DoH.
            rules.insert(0, {'type': 'logical', 'mode': 'and', 'rules': [
                {'ip_version': family}, {'type': 'logical', 'mode': 'or', 'rules': criteria},
            ], 'action': 'reject'})
    # sing-tun assigns each synthetic DNS endpoint to interface-address + 1.
    # Handle these exact resolver addresses before generic private bypass and
    # unavailable-family guards; they are not real private upstream resolvers.
    synthetic_dns = [str(ipaddress.ip_interface(prefix).ip + 1) for prefix in TUN_ADDRESSES]
    rules.insert(0, {'ip_cidr': [address + ('/128' if ':' in address else '/32') for address in synthetic_dns],
                     'port': [53], 'action': 'hijack-dns'})
    return {
        'log': {'level': 'info', 'timestamp': False},
        'dns': {
            'servers': [{'type': 'https', 'tag': 'dns-primary', 'server': '1.1.1.1' if primary.ipv4_address else '2606:4700:4700::1111',
                         'server_port': 443, 'path': '/dns-query', 'detour': 'primary',
                         'tls': {'enabled': True, 'server_name': 'cloudflare-dns.com'}},
                        {'type': 'https', 'tag': 'dns-aggregate',
                         'server': 'cloudflare-dns.com',
                         'domain_resolver': {'server': 'dns-bootstrap', 'strategy': 'prefer_ipv4'},
                         'server_port': 443, 'path': '/dns-query', 'detour': 'aggregate',
                         'tls': {'enabled': True, 'server_name': 'cloudflare-dns.com'}},
                        # 1.12 hosts transport answers locally, before the SOCKS
                        # detour. Both candidates survive healthy-pool changes;
                        # no system DNS or aggregation-DNS recursion is needed.
                        {'type': 'hosts', 'tag': 'dns-bootstrap',
                         'predefined': {'cloudflare-dns.com': ['1.1.1.1', '2606:4700:4700::1111']}}],
            'rules': ([{'process_name': list(bypass_processes), 'action': 'route', 'server': 'dns-primary'}] if bypass_processes else []),
            'final': 'dns-aggregate', 'strategy': 'prefer_ipv4',
        },
        'inbounds': [{'type': 'tun', 'tag': 'system-tun',
                      'interface_name': TUN_INTERFACE_NAME, 'address': list(TUN_ADDRESSES),
                      'mtu': 1500, 'auto_route': True, 'strict_route': True,
                      'route_exclude_address': list(TUN_ROUTE_EXCLUSIONS),
                      'stack': 'gvisor', 'udp_timeout': '2m'}],
        'outbounds': [aggregate, direct],
        'route': {'rules': rules, 'final': 'aggregate', 'auto_detect_interface': False,
                  'default_domain_resolver': 'dns-aggregate'},
    }


RUNTIME_FILE_SHA256 = {
    'sing-box.exe': 'f1e6453b62482a95c9461d2c84d8e1a95567609f739adf6a1227a9b96c578747',
    'wintun.dll': 'e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce',
}


def _runtime_directory(runtime_dir=None) -> Path:
    if runtime_dir is not None:
        return Path(runtime_dir).resolve()
    if hasattr(sys, '_MEIPASS'):
        return Path(sys._MEIPASS) / 'runtime'
    if getattr(sys, 'frozen', False):
        return Path(sys.executable).resolve().parent / 'runtime'
    return Path(__file__).resolve().parents[1] / 'runtime'


def runtime_status(runtime_dir=None) -> tuple[bool, str]:
    """Read trusted pins and notices; never execute an unverified file."""
    if os.name != 'nt' or struct.calcsize('P') != 8:
        return False, 'TUN runtime requires 64-bit Windows.'
    directory = _runtime_directory(runtime_dir)
    try:
        manifest = json.loads((directory / 'manifest.json').read_text(encoding='utf-8'))
        for name, expected in RUNTIME_FILE_SHA256.items():
            with (directory / name).open('rb') as stream:
                digest = hashlib.file_digest(stream, 'sha256').hexdigest()
            if digest != expected:
                return False, f'TUN runtime SHA-256 mismatch: {name}.'
        if (manifest.get('schema_version') != 1 or manifest.get('platform') != 'windows/amd64'
                or manifest.get('sing_box_version') != '1.12.12' or manifest.get('wintun_version') != '0.14.1'):
            return False, 'TUN runtime manifest does not identify the pinned versions.'
        for name in ('sing-box-LICENSE.txt', 'wintun-LICENSE.txt', 'GPL-3.0.txt'):
            if not (directory / 'licenses' / name).is_file():
                return False, f'TUN runtime license is missing: {name}.'
        return True, 'Verified sing-box 1.12.12 / Wintun 0.14.1 Windows amd64 runtime.'
    except (OSError, ValueError, TypeError) as error:
        return False, f'TUN runtime is unavailable: {error}'


def is_admin() -> bool:
    """Read current privilege; never invoke ShellExecute/UAC."""
    if os.name != 'nt':
        return False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except (AttributeError, OSError):
        return False


def _read_network_state() -> dict:
    """Inventory adapters, prefixes and routes with read-only Windows cmdlets."""
    if os.name != 'nt':
        raise OSError('Windows network inventory is unavailable')
    script = r"""
$ErrorActionPreference='Stop'
$adapters=@(Get-NetAdapter -IncludeHidden | ForEach-Object {
    [pscustomobject]@{name=$_.Name;index=$_.ifIndex;status=$_.Status.ToString()}
})
$addresses=@(Get-NetIPAddress | ForEach-Object {
    [pscustomobject]@{name=$_.InterfaceAlias;index=$_.InterfaceIndex;address=$_.IPAddress;prefix_length=$_.PrefixLength}
})
$routes=@(Get-NetRoute -PolicyStore ActiveStore | ForEach-Object {
    [pscustomobject]@{destination=$_.DestinationPrefix;index=$_.InterfaceIndex}
})
[pscustomobject]@{adapters=$adapters;addresses=$addresses;routes=$routes}|ConvertTo-Json -Depth 5 -Compress
"""
    result = subprocess.run(['powershell.exe', '-NoProfile', '-NonInteractive', '-Command', script],
                            capture_output=True, text=True, timeout=20,
                            creationflags=subprocess.CREATE_NO_WINDOW)
    if result.returncode:
        raise OSError('Read-only Windows network preflight failed: ' + result.stderr[-2048:])
    state = json.loads(result.stdout)
    if not isinstance(state, dict) or any(not isinstance(state.get(key), list)
                                          for key in ('adapters', 'addresses', 'routes')):
        raise ValueError('Windows network inventory is incomplete')
    return state


def _preflight_network(primary: _CapturedPrimary, state: dict) -> None:
    if any(item['name'].casefold() == TUN_INTERFACE_NAME.casefold() for item in state['adapters']):
        raise ValueError('Reserved NetFusion-TUN adapter already exists; it will not be reused or changed.')
    adapter = next((item for item in state['adapters']
                    if item['name'].casefold() == primary.adapter_name.casefold()
                    and item['index'] == primary.interface_index), None)
    if adapter is None or adapter.get('status', '').casefold() != 'up':
        raise ValueError('Captured primary interface is no longer available/up.')
    for source, index in ((primary.ipv4_address, primary.interface_index),
                          (primary.ipv6_address, primary.ipv6_interface_index)):
        if source and not any(item['address'] == source and item['index'] == index
                              and item['name'].casefold() == primary.adapter_name.casefold()
                              for item in state['addresses']):
            raise ValueError('Captured primary source address/interface index has changed.')
    reserved = tuple(ipaddress.ip_network(prefix, strict=False) for prefix in TUN_ADDRESSES)
    prefixes = [item['destination'] for item in state['routes']]
    prefixes += [f"{item['address'].split('%', 1)[0]}/{item['prefix_length']}" for item in state['addresses']]
    for text in prefixes:
        network = ipaddress.ip_network(text, strict=False)
        if network.prefixlen and any(network.version == owned.version and network.overlaps(owned)
                                     for owned in reserved):
            raise ValueError(f'Reserved TUN subnet overlaps an existing Windows route/address: {network}')


class _WindowsInstanceLease:
    """Atomic named-handle lease prevents cross-process TUN creation races."""

    def __init__(self):
        kernel = ctypes.WinDLL('kernel32', use_last_error=True)
        kernel.CreateMutexW.argtypes = [ctypes.c_void_p, wintypes.BOOL, wintypes.LPCWSTR]
        kernel.CreateMutexW.restype = wintypes.HANDLE
        kernel.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel.CloseHandle.restype = wintypes.BOOL
        self._kernel = kernel
        ctypes.set_last_error(0)
        self._handle = kernel.CreateMutexW(None, False, r'Global\NetFusion-TUN-Owner-v1')
        error = ctypes.get_last_error()
        if not self._handle:
            raise ctypes.WinError(error)
        if error == 183:  # ERROR_ALREADY_EXISTS: somebody holds the named lease.
            self.close()
            raise RuntimeError('Another NetFusion TUN owner/session holds the reserved interface lease.')

    def close(self) -> None:
        if getattr(self, '_handle', None):
            if not self._kernel.CloseHandle(self._handle):
                raise ctypes.WinError(ctypes.get_last_error())
            self._handle = None

    def __del__(self):
        try:
            self.close()
        except (AttributeError, OSError):
            pass


class _JobBasicLimitInfo(ctypes.Structure):
    _fields_ = [('PerProcessUserTimeLimit', ctypes.c_int64), ('PerJobUserTimeLimit', ctypes.c_int64),
                ('LimitFlags', wintypes.DWORD), ('MinimumWorkingSetSize', ctypes.c_size_t),
                ('MaximumWorkingSetSize', ctypes.c_size_t), ('ActiveProcessLimit', wintypes.DWORD),
                ('Affinity', ctypes.c_size_t), ('PriorityClass', wintypes.DWORD), ('SchedulingClass', wintypes.DWORD)]


class _JobIoCounters(ctypes.Structure):
    _fields_ = [(name, ctypes.c_uint64) for name in ('ReadOperationCount', 'WriteOperationCount',
                'OtherOperationCount', 'ReadTransferCount', 'WriteTransferCount', 'OtherTransferCount')]


class _JobExtendedLimitInfo(ctypes.Structure):
    _fields_ = [('BasicLimitInformation', _JobBasicLimitInfo), ('IoInfo', _JobIoCounters),
                ('ProcessMemoryLimit', ctypes.c_size_t), ('JobMemoryLimit', ctypes.c_size_t),
                ('PeakProcessMemoryUsed', ctypes.c_size_t), ('PeakJobMemoryUsed', ctypes.c_size_t)]


class _WindowsJob:
    """A non-inheritable KILL_ON_JOB_CLOSE handle owns every suspended child."""

    def __init__(self):
        if os.name != 'nt':
            raise OSError('Windows Job Objects are required for TUN supervision')
        self._kernel = ctypes.WinDLL('kernel32', use_last_error=True)
        self._kernel.CreateJobObjectW.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR]
        self._kernel.CreateJobObjectW.restype = wintypes.HANDLE
        self._kernel.SetInformationJobObject.argtypes = [wintypes.HANDLE, ctypes.c_int,
                                                        ctypes.c_void_p, wintypes.DWORD]
        self._kernel.SetInformationJobObject.restype = wintypes.BOOL
        self._kernel.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
        self._kernel.AssignProcessToJobObject.restype = wintypes.BOOL
        self._kernel.IsProcessInJob.argtypes = [wintypes.HANDLE, wintypes.HANDLE, ctypes.POINTER(wintypes.BOOL)]
        self._kernel.IsProcessInJob.restype = wintypes.BOOL
        self._kernel.CloseHandle.argtypes = [wintypes.HANDLE]
        self._kernel.CloseHandle.restype = wintypes.BOOL
        self._handle = self._kernel.CreateJobObjectW(None, None)
        if not self._handle:
            raise ctypes.WinError(ctypes.get_last_error())
        limits = _JobExtendedLimitInfo()
        limits.BasicLimitInformation.LimitFlags = 0x00002000  # JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        if not self._kernel.SetInformationJobObject(self._handle, 9, ctypes.byref(limits), ctypes.sizeof(limits)):
            error = ctypes.WinError(ctypes.get_last_error())
            self.close()
            raise error

    def assign(self, process: subprocess.Popen) -> None:
        if not self._kernel.AssignProcessToJobObject(self._handle, wintypes.HANDLE(int(process._handle))):
            raise ctypes.WinError(ctypes.get_last_error())

    def owns(self, process: subprocess.Popen) -> bool:
        owned = wintypes.BOOL()
        if not self._kernel.IsProcessInJob(wintypes.HANDLE(int(process._handle)), self._handle, ctypes.byref(owned)):
            raise ctypes.WinError(ctypes.get_last_error())
        return bool(owned.value)

    def close(self) -> None:
        if getattr(self, '_handle', None):
            if not self._kernel.CloseHandle(self._handle):
                raise ctypes.WinError(ctypes.get_last_error())
            self._handle = None

    def __del__(self):
        try:
            self.close()
        except (AttributeError, OSError):
            pass


def _spawn_managed(command, job: _WindowsJob, cwd: Path, *, graceful=False, env=None) -> subprocess.Popen:
    """Assign before resuming: there is no unowned execution/orphan window."""
    startup = subprocess.STARTUPINFO()
    startup.dwFlags |= subprocess.STARTF_USESHOWWINDOW
    startup.wShowWindow = 0  # SW_HIDE
    flags = 0x00000004  # CREATE_SUSPENDED; Popen closes the primary thread handle.
    if graceful:
        flags |= subprocess.CREATE_NEW_CONSOLE | subprocess.CREATE_NEW_PROCESS_GROUP
    else:
        flags |= subprocess.CREATE_NO_WINDOW
    process = subprocess.Popen([str(part) for part in command], cwd=str(cwd), shell=False,
                               stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                               bufsize=0, close_fds=True, creationflags=flags, startupinfo=startup, env=env)
    try:
        job.assign(process)
        native = ctypes.WinDLL('ntdll')
        native.NtResumeProcess.argtypes = [wintypes.HANDLE]
        native.NtResumeProcess.restype = ctypes.c_long
        result = native.NtResumeProcess(wintypes.HANDLE(int(process._handle)))
        if result < 0:
            raise OSError(f'Could not resume owned child (NTSTATUS {result & 0xffffffff:#x})')
        return process
    except BaseException:
        process.kill()
        process.wait(timeout=5)
        process.stdout.close()
        raise


def _probe_socks(address) -> None:
    with socket.create_connection(address, timeout=2) as connection:
        connection.settimeout(2)
        connection.sendall(b'\x05\x01\x00')
        reply = bytearray()
        while len(reply) < 2:
            part = connection.recv(2 - len(reply))
            if not part:
                break
            reply.extend(part)
        if bytes(reply) != b'\x05\x00':
            raise ValueError('Local aggregation SOCKS5 listener did not accept no-authentication negotiation')


def _verify_active_state(state: dict) -> int:
    owned = next((item for item in state['adapters']
                  if item['name'].casefold() == TUN_INTERFACE_NAME.casefold()), None)
    if owned is None or owned.get('status', '').casefold() != 'up':
        raise RuntimeError('Started child did not expose the owned NetFusion-TUN adapter')
    index = owned['index']
    for prefix in TUN_ADDRESSES:
        expected = ipaddress.ip_interface(prefix)
        if not any(item['index'] == index
                   and ipaddress.ip_address(item['address'].split('%', 1)[0]) == expected.ip
                   and item['prefix_length'] == expected.network.prefixlen for item in state['addresses']):
            raise RuntimeError('Started TUN address read-back does not match its reserved configuration')
    networks = [ipaddress.ip_network(item['destination'], strict=False) for item in state['routes']
                if item['index'] == index]
    for family, default in ((4, '0.0.0.0/0'), (6, '::/0')):
        required = [ipaddress.ip_network(default)]
        for exclusion in TUN_ROUTE_EXCLUSIONS:
            excluded = ipaddress.ip_network(exclusion)
            if excluded.version == family:
                required = [part for network in required
                            for part in (network.address_exclude(excluded)
                                         if excluded.subnet_of(network) else [network])]
        # Collapse adjacent/overlapping prefixes before comparing every piece
        # of the configured capture range. A single /1 or /2 is not capture.
        observed = list(ipaddress.collapse_addresses(network for network in networks
                                                     if network.version == family))
        if not all(any(part.subnet_of(network) for network in observed) for part in required):
            raise RuntimeError(f'Started TUN IPv{family} capture routes do not cover the configured range')
    return index


_CONSOLE_BREAK_SCRIPT = r"""
$ErrorActionPreference='Stop'
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class NetFusionConsoleBridge {
    [DllImport("kernel32.dll", SetLastError=true)] public static extern bool AttachConsole(uint pid);
    [DllImport("kernel32.dll", SetLastError=true)] public static extern bool FreeConsole();
    [DllImport("kernel32.dll", SetLastError=true)] public static extern bool SetConsoleCtrlHandler(IntPtr handler, bool add);
    [DllImport("kernel32.dll", SetLastError=true)] public static extern bool GenerateConsoleCtrlEvent(uint type, uint group);
}
'@
$pidTarget=[uint32]$env:NETFUSION_SIGNAL_PID
[void][NetFusionConsoleBridge]::FreeConsole()
if (-not [NetFusionConsoleBridge]::AttachConsole($pidTarget)) { exit 1 }
[void][NetFusionConsoleBridge]::SetConsoleCtrlHandler([IntPtr]::Zero,$true)
$ok=[NetFusionConsoleBridge]::GenerateConsoleCtrlEvent(1,$pidTarget)
Start-Sleep -Milliseconds 100
[void][NetFusionConsoleBridge]::FreeConsole()
if (-not $ok) { exit 2 }
"""


class TunManager:
    """An explicit, fail-closed TUN session bound to its pre-captured primary.

    start() returns success only after config check, startup readiness and owned
    adapter/address/route read-back. stop() is idempotent and reaps children.
    Never use an OS-level uncaptured exemption for process/subnet bypass: these
    rules are captured and re-dialed by the physical/source-bound direct outbound.
    """

    START_TIMEOUT = 10.0
    CHECK_TIMEOUT = 15.0
    STOP_TIMEOUT = 5.0

    def __init__(self, primary_path, socks_address=('127.0.0.1', 10800),
                 bypass_subnets=None, bypass_processes=None, runtime_dir=None):
        self._primary = _capture_primary(primary_path)
        self._socks_address = _validated_socks(socks_address)
        policy = BypassRules(bypass_subnets, bypass_processes)
        self._bypass_subnets = tuple(policy.subnets)
        self._bypass_processes = tuple(policy.processes)
        self._runtime_dir = _runtime_directory(runtime_dir)
        self._lock = threading.RLock()
        self._log_lock = threading.Lock()
        self._logs = deque(maxlen=120)
        self._running = False
        self._status = 'TUN is stopped.'
        self._process = None
        self._job = None
        self._lease = None
        self._reader = None
        self._config_dir = None
        self._active_index = None
        self._had_run = False

    @property
    def running(self) -> bool:
        with self._lock:
            return bool(self._running and self._process is not None and self._process.poll() is None)

    @property
    def diagnostics(self) -> str:
        with self._lock, self._log_lock:
            return (self._status[:2048] + '\n' + '\n'.join(self._logs)).rstrip()[:65536]

    def _log(self, message: str) -> None:
        with self._log_lock:
            self._logs.append(message[-512:])

    def _read_output(self, process, ready=None) -> None:
        pending = b''
        try:
            while True:
                chunk = process.stdout.read(4096)
                if not chunk:
                    break
                pending += chunk
                if ready is not None and b'sing-box started' in pending:
                    ready.set()
                lines = pending.split(b'\n')
                pending = lines.pop()[-4096:]
                for line in lines:
                    self._log(line.decode('utf-8', 'replace').strip())
            if pending:
                self._log(pending.decode('utf-8', 'replace').strip())
        except (OSError, ValueError):
            pass  # Closing a stopped child's pipe is expected.

    def _check_config(self, path: Path) -> None:
        child = _spawn_managed([self._runtime_dir / 'sing-box.exe', 'check', '-c', path],
                               self._job, self._runtime_dir)
        reader = threading.Thread(target=self._read_output, args=(child,), daemon=True)
        reader.start()
        try:
            try:
                code = child.wait(timeout=self.CHECK_TIMEOUT)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait(timeout=5)
                raise RuntimeError('sing-box check timed out; TUN was not started')
            if code:
                reader.join(timeout=1)
                raise RuntimeError(f'sing-box check rejected configuration (exit {code})')
        finally:
            reader.join(timeout=1)
            child.stdout.close()

    def _interrupt(self, process) -> bool:
        environment = {**os.environ, 'NETFUSION_SIGNAL_PID': str(process.pid)}
        if self._config_dir is not None:
            environment.update(TEMP=str(self._config_dir), TMP=str(self._config_dir))
        helper = None
        try:
            helper = _spawn_managed(['powershell.exe', '-NoProfile', '-NonInteractive', '-Command',
                                     _CONSOLE_BREAK_SCRIPT], self._job, self._runtime_dir, env=environment)
            output, _ = helper.communicate(timeout=8)
            if output:
                self._log(output.decode('utf-8', 'replace'))
            return helper.returncode == 0
        except (OSError, subprocess.SubprocessError):
            return False
        finally:
            if helper is not None:
                if helper.poll() is None:
                    helper.kill()
                    helper.wait(timeout=5)
                helper.stdout.close()

    def _cleanup_readback(self) -> tuple[bool, str]:
        try:
            state = _read_network_state()
            if any(item['name'].casefold() == TUN_INTERFACE_NAME.casefold() for item in state['adapters']):
                return False, 'Owned TUN adapter still exists; no unrelated adapter or route was removed.'
            if self._active_index is not None and any(item['index'] == self._active_index for item in state['routes']):
                return False, 'Routes remain on the previous TUN index; cleanup is not verified.'
            return True, ''
        except (OSError, ValueError, KeyError, TypeError) as error:
            return False, f'TUN cleanup read-back failed: {error}'

    def _shutdown(self, *, graceful=True) -> tuple[bool, str]:
        self._running = False
        forced = False
        process = self._process
        if process is not None:
            if process.poll() is None:
                signalled = graceful and self._interrupt(process)
                try:
                    process.wait(timeout=self.STOP_TIMEOUT if signalled else 0.2)
                except subprocess.TimeoutExpired:
                    forced = True
                    process.kill()
                    process.wait(timeout=5)
            if self._reader is not None:
                self._reader.join(timeout=1)
            process.stdout.close()
        self._process = None
        self._reader = None
        if self._job is not None:
            self._job.close()  # Kills any descendants even after graceful root exit.
            self._job = None
        warning = ''
        if self._config_dir is not None:
            try:
                shutil.rmtree(self._config_dir)
            except OSError as error:
                warning = f'Private configuration cleanup failed: {error}'
            else:
                self._config_dir = None
        clean = True
        if self._had_run:
            clean, network_warning = self._cleanup_readback()
            warning = '\n'.join(filter(None, (warning, network_warning)))
        if clean:
            self._had_run = False
            self._active_index = None
            if self._lease is not None:
                self._lease.close()
                self._lease = None
        if forced:
            warning = '\n'.join(filter(None, ('Child required forced termination; graceful network teardown is not guaranteed.', warning)))
        return clean and not warning, warning

    def _watch_exit(self, process) -> None:
        process.wait()
        with self._lock:
            if self._process is process and self._running:
                self._status = f'TUN child exited unexpectedly (exit {process.returncode}).'
                _, warning = self._shutdown(graceful=False)
                if warning:
                    self._status += '\n' + warning

    def start(self) -> bool:
        with self._lock:
            if self.running:
                return True
            if not is_admin():
                self._status = 'TUN requires administrator privileges; restart explicitly as administrator. No changes made.'
                return False
            available, reason = runtime_status(self._runtime_dir)
            if not available:
                self._status = reason
                return False
            with self._log_lock:
                self._logs.clear()
            try:
                config = build_tun_config(self._primary, self._socks_address,
                                          self._bypass_subnets, self._bypass_processes)
                self._lease = _WindowsInstanceLease()
                _preflight_network(self._primary, _read_network_state())
                try:
                    _probe_socks(self._socks_address)
                except (OSError, ValueError) as error:
                    raise RuntimeError(f'Local aggregation SOCKS5 preflight failed: {error}') from error
                self._job = _WindowsJob()
                root = Path(os.environ.get('LOCALAPPDATA', Path.home())) / 'NetFusion' / 'tun'
                root.mkdir(mode=0o700, parents=True, exist_ok=True)
                self._config_dir = Path(tempfile.mkdtemp(prefix='session-', dir=root))
                path = self._config_dir / 'config.json'
                with path.open('x', encoding='utf-8') as stream:
                    json.dump(config, stream, indent=2)
                self._check_config(path)
                ready = threading.Event()
                self._process = _spawn_managed([self._runtime_dir / 'sing-box.exe', 'run', '-c', path],
                                              self._job, self._runtime_dir, graceful=True)
                self._had_run = True
                self._reader = threading.Thread(target=self._read_output, args=(self._process, ready), daemon=True)
                self._reader.start()
                deadline = time.monotonic() + self.START_TIMEOUT
                while not ready.wait(timeout=0.05):
                    if self._process.poll() is not None:
                        raise RuntimeError(f'TUN child failed during startup (exit {self._process.returncode})')
                    if time.monotonic() >= deadline:
                        raise RuntimeError('TUN startup readiness timed out')
                if self._process.poll() is not None:
                    raise RuntimeError('TUN child exited before startup verification')
                self._active_index = _verify_active_state(_read_network_state())
                self._running = True
                self._status = f'TUN running: {TUN_INTERFACE_NAME}; bypass and DNS bound to {self._primary.adapter_name}.'
                threading.Thread(target=self._watch_exit, args=(self._process,), daemon=True).start()
                return True
            except Exception as error:
                self._status = f'TUN activation failed: {error}'
                _, warning = self._shutdown()
                if warning:
                    self._status += '\n' + warning
                return False

    def stop(self) -> bool:
        with self._lock:
            if self._process is None and self._job is None and self._config_dir is None and self._lease is None:
                return True
            clean, warning = self._shutdown()
            self._status = 'TUN stopped.' + ('\n' + warning if warning else '')
            return clean
