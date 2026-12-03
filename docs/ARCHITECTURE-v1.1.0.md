# NetFusion v1.1.0 architecture

## Baseline

Python/PySide6 Windows application, HTTP CONNECT and SOCKS5 TCP listeners, IPv4 source/interface binding, destination-host affinity, recoverable DPAPI-protected current-user WinINet proxy lease. The v1.0.5 baseline has 21 passing unittest tests. No remote repository writes are part of this upgrade.

## Data path

```
Proxy-aware apps -> HTTP / SOCKS5 (TCP + UDP) -> live weighted scheduler
                                             -> source IP + Windows interface binding -> ISP
System IP traffic -> sing-box + Wintun -> SOCKS5 --^
                     | process / subnet bypass -> primary physical interface
```

The aggregation unit is a TCP connection or UDP destination flow, not an individual packet. Healthy existing flows remain pinned to their chosen source IP; health and discovery changes affect new flows only. A disappeared physical uplink cannot preserve TCP connections already using that uplink. One ordinary single-flow transfer is not bonded; aggregate throughput gains require concurrent streams and independent internet uplinks.

## Modules and contracts

- `proxy_engine.py`: `AdapterPath`, dynamic `PathScheduler`, Windows IPv4/IPv6 binding, HTTP CONNECT, SOCKS5 CONNECT/UDP ASSOCIATE, bounded relays, per-path traffic/connection counters. `LocalProxyEngine.update_paths(paths)` changes only new-flow eligibility; `telemetry_snapshot()` reports payload bytes and active connections. Existing constructor/listener API remains compatible.
- `network_monitor.py`: `get_network_snapshot()` returns `(adapter_rows, counter_rows)` with Windows-native names/indices, IPv4/IPv6 addresses, gateways and numeric link speeds. `paths_from_adapters(rows)` returns usable `AdapterPath`s. `HealthMonitor` probes source/interface-bound connectivity asynchronously and maintains rolling latency/loss with failure/recovery hysteresis. NetFusion's own virtual interface is visible but never eligible as an uplink.
- `routing_rules.py`: validated IPv4/IPv6 CIDR and executable bypass policy; loopback client process ownership resolved on Windows where available. Proxy-mode ownership cannot identify a browser's subprocess beyond the process opening the connection. TUN mode applies sing-box process rules.
- `proxy_settings.py`: durable encrypted ownership-aware Windows proxy lease. Restore only values still owned by NetFusion. Never overwrite an existing proxy/PAC without explicit intent. Cleanup must run before closing listeners; retain recovery state on errors.
- `tun_manager.py`: pinned sing-box/Wintun assets, generated and `sing-box check`-validated config, admin preflight, reserved interface/subnets, primary-interface-bound bypass (including original/private DNS destinations), prioritized synthetic TUN resolver interception with primary DNS selection for bypass processes, and dual-family statically bootstrapped ordinary DoH through aggregation, subprocess supervision and Windows kill-on-close job ownership. Do not silently activate or elevate TUN on application launch.
- `main.py`: explicit routing/scheduler controls, adapter health and telemetry, persisted bypass rules, tray mode switch, Start/Stop/Exit, passive launch and minimize-to-tray without stopping healthy routing.
- `tools/`, spec, build script and installer: pinned runtime acquisition with SHA-256 verification, dependency/license notices, VERSION 1.1.0, self-contained portable EXE and installer. Code signing remains optional and unsigned artifacts are labeled.

## Reference audit and licensing

HypoMux checkout `b4add2b9ef20d0f176b04bd053ab8d136a1a856f` implements Go/Wails connection-level scheduling and a sing-box/Wintun bridge through local SOCKS channels. Its implementation is AGPL-3.0; NetFusion uses its architecture as a reference and does not incorporate its source. Redistributed sing-box binaries require the matching upstream license and corresponding source/build materials. Official Wintun prebuilt DLL redistribution has its own license, which must accompany the unmodified binary. Process bypass in TUN mode means a direct, primary-interface-bound outbound after capture, not an OS-level process exemption from interception.

## Verification boundaries

Run test-first vertical behavior slices, real loopback HTTP/CONNECT/SOCKS TCP/UDP/IPv6 tests, scheduler churn and source-address assertions, proxy ownership/rollback tests, actual sing-box configuration checks, GUI smoke checks and packaged executable self-tests. Actual registry tests must snapshot and read back the exact values, use isolated recovery settings and restore in a finally block. Never disable security controls, disconnect adapters, replace user routes or change DNS for unattended testing. Elevated TUN and independent-uplink throughput qualification must be reported separately from unit or loopback results.
