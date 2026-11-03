# NetFusion 1.0.5

NetFusion is a Windows 10/11 x64 tray app with passive adapter monitoring and an on-demand local per-connection proxy. It starts in passive mode and does not change routes, DNS, firewall rules, TCP tuning, proxy settings, or Cloudflare WARP until the user explicitly starts Boost. Boost uses the current user's proxy setting only when it can safely save and restore it.

## What changed in 1.0.5

- Boost accepts two or more usable IPv4 uplinks instead of requiring one Ethernet and one Wi-Fi adapter.
- Recognizes Wi-Fi, Ethernet, USB/RNDIS tethering, cellular/mobile broadband, Bluetooth PAN, and other physical adapters. A path must be up and have an IPv4 address and default gateway. Known WARP, VPN, tunnel, loopback, and common VM adapters are excluded.
- Shows the number of usable uplinks and labels throughput as system-wide adapter traffic, not traffic relayed by NetFusion.
- The proxy scheduler distributes separate destination hosts among all available paths. It keeps host affinity and tries another path if the selected one cannot connect.
- On upgrades, the installer replaces the bundled `_internal` runtime directory so obsolete DLLs from an older PyInstaller/Qt build cannot remain beside the new runtime.

Adapter labels and driver behavior vary. USB tethering, Bluetooth PAN, mobile broadband, Wi-Fi dongles, and PCIe cards are supported only when Windows exposes them as separate active adapters with a usable IPv4 address and default gateway. Multiple adapters do not necessarily mean independent internet connections; a phone sharing one upstream over USB and Wi-Fi may be the same underlying link. A Wi-Fi adapter generally cannot use two Wi-Fi networks simultaneously unless its driver supports that mode.

## Behavior and limitations

- Startup and Windows sign-in always begin in passive mode. The user must click **Boost Connections**. Stop Boost, disconnecting a selected adapter, or activating WARP stops Boost and attempts to restore the previous user proxy settings.
- Boost runs local HTTP/HTTPS proxy `127.0.0.1:10801` and SOCKS5 proxy `127.0.0.1:10800`. New IPv4 TCP connections are pinned to one adapter. Different destination hosts can use different links; one TCP connection or one single-stream download is never split across links.
- This is not full system-wide bonding or a virtual network adapter. Applications must honor the Windows proxy or be configured to use the local proxy. A single download benefits only if it opens multiple proxy-aware connections to different hosts. True single-download bonding generally needs a remote aggregation server and a client/server tunnel designed for it.
- IPv6 proxy destinations are not supported. Active WARP coexistence is intentionally blocked pending validation. Chrome, Steam, and speed-test behavior can vary by browser/site and should be verified on the target PC. Host affinity can still fail if the proxy's selected ISP path changes or an origin rejects the connection.
- The local proxy has a 64-client cap and bounded relay buffers. At full load, buffers can use up to roughly 128 MiB, before socket and runtime overhead. The monitor polls at 8 seconds while visible and 30 seconds while hidden/passive.

## Smart App Control and signing

The installer produced by a normal local build is **unsigned**. A self-signed certificate installed in your own Windows trust store can help only on devices where that certificate has also been installed and trusted; it does not establish public trust for people downloading from GitHub. Never ask users to disable Smart App Control to run NetFusion.

For public distribution, sign the app binaries and installer with a code-signing identity chained to a CA in Microsoft's Trusted Root Program (or distribute through the Microsoft Store and use its signing flow). Microsoft reputation may take time to build, so even a valid signature does not guarantee that every warning disappears immediately. This repo does not include a signing key or certificate. See Microsoft's [Smart App Control overview](https://learn.microsoft.com/en-us/windows/apps/develop/smart-app-control/overview), [code-signing guidance](https://learn.microsoft.com/en-us/windows/apps/develop/smart-app-control/code-signing-for-smart-app-control), and [signing options](https://learn.microsoft.com/en-us/windows/apps/package-and-deploy/code-signing-options).

For individual developers outside the US and Canada, Microsoft's current Artifact Signing guidance points to an OV code-signing certificate from a trusted CA. Expect identity checks and hardware-backed key storage, and confirm the current price and India eligibility with the CA before purchasing. For direct GitHub `.exe` distribution, this is the selected signing route. The Microsoft Store's free signing applies to Store-submitted MSIX packages; it does not sign an `.exe` installer for GitHub.

Inno Setup 6's compiler states non-commercial use only; obtain an appropriate license before commercial distribution.

## Run from source

In PowerShell, from the project folder:

```powershell
py -3.14 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python .\src\main.py
```

To start hidden in the tray:

```powershell
python .\src\main.py --tray
```

The first run enables launch at sign-in by default. Turn it off in the dashboard if preferred. Closing the dashboard minimizes it to the tray; use **Exit NetFusion** from the tray menu to quit.

## Build the Windows x64 installer

Install 64-bit Python 3.14 and Inno Setup 6, then run:

```powershell
Set-ExecutionPolicy -Scope Process Bypass
.\build_windows.ps1
```

The installer is written to `dist\installer\NetFusion-Setup-x64.exe`. It bundles Python and Qt, so recipients do not need Python installed. The default build is unsigned and may be blocked by Smart App Control on some Windows devices; see the signing section before public release.

If the standard Python 3.14 build environment is unavailable but you already have a working environment with PySide6 and PyInstaller, you can build without changing its packages and keep output separate:

```powershell
.\build_windows.ps1 -PythonExecutable .\.venv\Scripts\python.exe `
  -UseExistingEnvironment -OutputDirectory dist-v1.0.5
```

This uses the versions already installed in that environment. For v1.0.5, the tested alternate build used Python 3.15 and PySide6 6.12.0. The normal pinned Python 3.14 build remains the reproducible default.

To sign, install the certificate and its private key in `CurrentUser\My`, install the Windows SDK's SignTool, then set `NETFUSION_SIGN_CERT_THUMBPRINT` to the certificate thumbprint before running the build. The build script signs and verifies the bundled EXE/DLL/PYD files and installer. Do not commit or share private signing keys or PINs.

## Verification

Run automated tests with:

```powershell
$env:QT_QPA_PLATFORM = 'offscreen'
python -m unittest discover -s tests -v
```

Version is stored in `VERSION`. Boost can be verified by confirming its active badge, local proxy listeners, and that applications using the proxy load sites. The dashboard download/upload rates are OS adapter totals, not NetFusion relay counters. Always compare a single link against Boost with the same service; results depend on the app's connection pattern and destination.
