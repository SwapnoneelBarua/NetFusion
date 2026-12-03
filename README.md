# NetFusion 1.1.0

Windows 10/11 x64 tray app for **multi-interface concurrent-stream aggregation**, using Python/PySide6, Windows source/interface-bound proxies, and optional sing-box/Wintun TUN capture.

**One TCP connection or UDP/QUIC flow is not bonded.** Aggregate gains need simultaneous streams over independent uplinks. Two adapters sharing one upstream do not create bandwidth. A flow on a disconnected physical link cannot transparently migrate to another public IP.

## Features

- Physical and virtual adapter discovery: Ethernet, Wi-Fi, USB/RNDIS, Bluetooth PAN and Windows-exposed VPNs, with IPv4/IPv6 sources, gateways, speeds and metrics. NetFusion's own TUN is not an egress candidate.
- Smooth weighted round-robin or least-loaded scheduling; optional host affinity for IP-sensitive origins. Default path weights are equal. Pool/health updates preserve unaffected established flows.
- IPv4 `IP_UNICAST_IF` and IPv6 `IPV6_UNICAST_IF`, plus explicit source binding. IPv6 literals work in HTTP forwarding, CONNECT and SOCKS5.
- HTTP/HTTPS CONNECT **127.0.0.1:10801**; SOCKS5 TCP/UDP **127.0.0.1:10800**. UDP destination flows stay pinned; SOCKS fragments are rejected. HTTP proxying does not carry arbitrary UDP.
- Gateway ICMP latency/no-reply loss and independent TCP health hysteresis per IP family. Missing ping replies may mean filtering/local errors, not Internet loss.
- DPAPI-encrypted proxy ownership journal and separate same-user parent-death guardian. Existing active proxy/PAC/autodetect is preserved; manual application proxy configuration remains available.
- Optional pinned **sing-box 1.12.12 / Wintun 0.14.1** TUN bridge with checked config, network collision checks, readiness/read-back, ownership lease and kill-on-close Job Objects. No silent elevation.
- Strict CIDR/executable-name bypass, including private/loopback/link-local/IPv6 ULA defaults. Proxy ownership matching is best effort. TUN bypass re-dials through a captured physical primary **after capture**, not an OS capture exemption.
- English dashboard/tray Start, Stop, mode switch and Exit. Closing to tray keeps routing active. Sign-in registration is opt-in and launches passively.
- Separate OS adapter totals/rates and forwarded-proxy counters/rates. Virtual counters may overlap physical traffic; direct TUN bypass is not aggregation-proxy payload.

## Use

Open NetFusion, connect independent uplinks, select System Proxy or TUN and an algorithm, then **Start Routing**. One usable path can route but cannot aggregate. Mode/policy changes require Stop. Use Stop or tray Exit for cleanup; a cleanup failure remains visible rather than being reported as successful.

Opening the app activates no proxy listener, takeover or TUN. Discovery and outbound health probes run in the background. TUN requires explicit **Run as administrator**, a usable captured physical primary and the verified runtime. Virtual/VPN/WARP coexistence remains unqualified. Proxy-ignoring applications require manual configuration or TUN; unavailable process ownership prevents guaranteed proxy executable bypass.

## Source setup and tests

From this directory in PowerShell:

```powershell
uv venv .venv --python 3.14.8
uv pip install --python .venv\Scripts\python.exe -r requirements.txt -r requirements-build.txt -r requirements-dev.txt
.\.venv\Scripts\python.exe .\tools\fetch_runtime.py
.\.venv\Scripts\python.exe .\src\main.py
```

Acquisition verifies archive/binary hashes, official Wintun Authenticode and Go dependency source checksums. It does not load a driver or change routing. Keep the generated `runtime` directory for building. `--tray` starts hidden where a tray exists.

Use **pytest**, not unittest discovery alone (which misses pytest-based UDP/monitor/ICMP/TUN/packaging tests):

```powershell
$env:QT_QPA_PLATFORM = 'offscreen'
.\.venv\Scripts\python.exe -m pytest -p no:cacheprovider tests -q -W error
```

Two acquisition integration tests need `NETFUSION_RUNTIME_CACHE` pointing to the official archive cache. A side-effect-free passive Windows Qt render:

```powershell
$env:QT_QPA_PLATFORM = 'windows'
.\.venv\Scripts\python.exe .\src\main.py --smoke-test --smoke-output .\smoke.json --smoke-screenshot .\smoke.png
```

**Opt-in live qualification temporarily changes current-user proxy settings**, runs HTTPS requests, checks normal/forced-parent-death restoration and exact registry/listener cleanup. It preserves existing active proxies and does not activate TUN:

```powershell
.\.venv\Scripts\python.exe .\tools\qualify_windows.py --manage-system-proxy --output C:\path\to\new-evidence-directory
```

Loopback/source-binding tests do not prove two independent WANs or throughput gains. Elevated TUN, multi-WAN churn, sustained throughput and clean Windows installation remain separate acceptance checks; see `ROADMAP.md`.

## Build and distribution

Install Inno Setup, then ` .\build_windows.ps1 ` uses pinned CPython 3.14.8 x64. An existing environment with exact package pins can be reused without package changes:

```powershell
.\build_windows.ps1 -UseExistingEnvironment -PythonExecutable .\.venv\Scripts\python.exe -OutputDirectory dist-v1.1.0
```

The output directory must be empty. Products:

- `NetFusion\NetFusion.exe` with the complete `_internal` directory.
- `NetFusion-1.1.0-x64.exe`, standalone portable EXE.
- `NetFusion-1.1.0-Setup-x64.exe`, English per-user installer.
- `NetFusion-1.1.0-source.zip`, corresponding sources and SHA-256 checksums.

Publish the source companion beside both downloadable EXEs. Notices/licenses stay inside binary bundles; large vendor sources are separate. HypoMux was an **AGPL architecture reference**, not incorporated source. sing-box is GPL-3.0-or-later; Wintun's official prebuilt DLL has separate redistribution terms. Hash/source verification is not a legal opinion; review `runtime/SOURCE_COMPLIANCE.md` before publication.

Builds are **unsigned** unless a real identity/SignTool is configured through `NETFUSION_SIGN_CERT_THUMBPRINT`. Only NetFusion entry points/installer are signed; pinned upstream binaries are immutable. Wintun's vendor signature does not confer trust on NetFusion. Do not disable Smart App Control, install test roots or lower security. A public signature alone does not guarantee reputation. Ensure Inno Setup licensing fits the intended distribution.
