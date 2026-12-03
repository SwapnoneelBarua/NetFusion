"""Opt-in live Windows qualification. Never enables TUN or changes routes/DNS.

Use --manage-system-proxy only when temporary current-user WinINet takeover is
intended. Existing active manual/PAC/autodetect configurations are preserved.
The parent snapshots exact values, independently reads restoration and retains
DPAPI recovery records if another program changes settings during the check.
"""
from __future__ import annotations

import argparse
import dataclasses
import http.client
import ipaddress
import json
import os
from pathlib import Path
import socket
import ssl
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from network_monitor import get_network_snapshot, paths_from_adapters, probe_path
from icmp_probe import ping_gateway
from proxy_engine import LocalProxyEngine, AdapterPath
from proxy_guardian import FileRecoverySettings, start_proxy_guardian
from proxy_settings import SystemProxyLease, _read_snapshot, recover_pending_system_proxy
from routing_rules import BypassRules


def https_through_proxy(address, host="example.com"):
    connection = http.client.HTTPSConnection(address[0], address[1], timeout=15, context=ssl.create_default_context())
    connection.set_tunnel(host, 443)
    try:
        connection.request("GET", "/", headers={"User-Agent": "NetFusion-qualification/1.1.0"})
        response = connection.getresponse()
        body = response.read(4096)
        return {"host": host, "status": response.status, "bytes_read": len(body), "tls_verified": True}
    finally:
        connection.close()


def child_session(directory: Path, mode: str, guardian_executable: Path | None):
    adapters, _ = get_network_snapshot()
    paths = paths_from_adapters(adapters)
    if not paths:
        raise RuntimeError("No active interface is available for qualification")
    engine = LocalProxyEngine(paths, http_address=("127.0.0.1", 0), socks_address=("127.0.0.1", 0), bypass_rules=BypassRules())
    engine.start()
    guardian = None
    lease = None
    try:
        if guardian_executable is not None:
            import proxy_guardian
            def frozen_command(parent, cancel, ready, record, token):
                return [str(guardian_executable), "--proxy-guardian", "--parent-handle", str(parent),
                        "--parent-pid", str(os.getpid()), "--cancel-handle", str(cancel),
                        "--ready-handle", str(ready), "--record-path", str(record), "--lease-token", token]
            proxy_guardian._guardian_command = frozen_command
        guardian = start_proxy_guardian(None, record_path=directory / "qualification.lease", ready_timeout=30)
        lease = SystemProxyLease(guardian.settings, proxy_address=engine.addresses[0])
        takeover = lease.acquire()
        if takeover != "managed":
            raise RuntimeError("Existing active proxy/PAC/autodetect was preserved; live takeover check skipped")
        applied = _read_snapshot()
        receipt = {"parent_pid": os.getpid(), "guardian_pid": guardian.process.pid,
                   "http": engine.addresses[0], "socks": engine.addresses[1], "applied": applied,
                   "takeover": takeover, "paths": [dataclasses.asdict(path) for path in paths],
                   "https": https_through_proxy(engine.addresses[0]), "telemetry": engine.telemetry_snapshot()}
        (directory / "ready.json").write_text(json.dumps(receipt, indent=2), encoding="utf-8")
        if mode == "normal":
            released, message = lease.release()
            if not released:
                raise RuntimeError(message)
            cancelled, message = guardian.cancel()
            if not cancelled:
                raise RuntimeError(message)
            receipt.update(restored=True, guardian_exit=guardian.process.returncode)
            (directory / "result.json").write_text(json.dumps(receipt, indent=2), encoding="utf-8")
        else:
            while True:
                time.sleep(.1)  # Parent intentionally terminates this process after reading ready.json.
    finally:
        if lease is not None:
            lease.release()
        if guardian is not None:
            guardian.cancel()
        engine.stop()


def run_qualification(output: Path, manage_proxy=False, guardian_executable=None):
    output.mkdir(parents=True, exist_ok=False)
    adapters, _ = get_network_snapshot()
    paths = paths_from_adapters(adapters)
    result = {"version": (ROOT / "VERSION").read_text().strip(), "adapter_count": len(adapters),
              "uplink_count": len(paths), "paths": [dataclasses.asdict(path) for path in paths],
              "live_tun_tested": False, "two_independent_uplinks_tested": False,
              "health": [], "proxy_checks": []}
    for path in paths:
        for family, address in ((socket.AF_INET, path.ipv4_address), (socket.AF_INET6, path.ipv6_address)):
            if address:
                result["health"].append({"interface_index": path.interface_index, "family": int(family),
                                         "ping_ms": [ping_gateway(path, family) for _ in range(3)],
                                         "tcp_latency_ms": probe_path(path, family=family)})
    if manage_proxy:
        initial = _read_snapshot()
        for mode in ("normal", "crash"):
            directory = output / mode
            directory.mkdir()
            command = [sys.executable, str(Path(__file__).resolve()), "--child", mode, "--output", str(directory)]
            if guardian_executable is not None:
                command += ["--guardian-executable", str(guardian_executable)]
            child = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                     creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
            try:
                ready = directory / "ready.json"
                deadline = time.monotonic() + 60
                while not ready.exists() and child.poll() is None and time.monotonic() < deadline:
                    time.sleep(.05)
                if not ready.exists():
                    raise RuntimeError("Qualification child failed before live readiness")
                receipt = json.loads(ready.read_text(encoding="utf-8"))
                if mode == "crash":
                    current = _read_snapshot()
                    if current != {name: tuple(value) if value is not None else None for name, value in receipt["applied"].items()}:
                        raise RuntimeError("Proxy settings changed by another program during qualification")
                    child.kill()
                stdout, stderr = child.communicate(timeout=30)
                if mode == "normal" and child.returncode:
                    raise RuntimeError(stderr.decode(errors="replace"))
                deadline = time.monotonic() + 30
                while (_read_snapshot() != initial or (directory / "qualification.lease").exists()) and time.monotonic() < deadline:
                    time.sleep(.05)
                restored = _read_snapshot() == initial
                if not restored or (directory / "qualification.lease").exists():
                    raise RuntimeError("Exact proxy restoration or encrypted-record removal was not verified")
                for endpoint in (receipt["http"], receipt["socks"]):
                    try:
                        with socket.create_connection(tuple(endpoint), timeout=.2):
                            raise RuntimeError("A qualification listener unexpectedly remained open")
                    except OSError:
                        pass
                receipt.update(mode=mode, parent_exit=child.returncode, exact_registry_restored=restored,
                               lease_removed=True, listeners_closed=True)
                result["proxy_checks"].append(receipt)
            finally:
                if child.poll() is None:
                    child.kill()
                child.communicate(timeout=10)
                settings = FileRecoverySettings(directory / "qualification.lease")
                if settings.value("pendingSystemProxyLease", ""):
                    recover_pending_system_proxy(settings)
                if _read_snapshot() != initial:
                    raise RuntimeError("Proxy no longer matches the initial snapshot. Recovery journal retained; do not overwrite another app's values.")
    (output / "qualification.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(json.dumps({"report": str(output / "qualification.json"), "uplinks": len(paths),
                      "proxy_checks": [{key: row[key] for key in ("mode", "exact_registry_restored", "lease_removed", "listeners_closed")} for row in result["proxy_checks"]]}, indent=2))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--manage-system-proxy", action="store_true")
    parser.add_argument("--guardian-executable", type=Path)
    parser.add_argument("--child", choices=("normal", "crash"))
    args = parser.parse_args()
    if sys.platform != "win32":
        parser.error("Qualification requires Windows")
    if args.child:
        child_session(args.output, args.child, args.guardian_executable)
    else:
        run_qualification(args.output, args.manage_system_proxy, args.guardian_executable)


if __name__ == "__main__":
    main()
