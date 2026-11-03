# NetFusion 1.0.5 release status

## Implemented in source

- Passive start remains unchanged; Boost is still a user action and only starts with at least two eligible adapter paths.
- Adapter eligibility is no longer limited to an Ethernet + Wi-Fi pair. The detector recognizes Wi-Fi, Ethernet, RNDIS/USB and cellular tethering, Bluetooth PAN, and other physical network adapters, and requires the adapter to be up with IPv4 address, gateway, and interface index.
- Common WARP, VPN, tunnel, loopback, and VM adapter names are excluded. WARP becoming active during Boost still triggers a safe stop/recovery attempt.
- Failed preferred-path connections now update that host's affinity to the path that succeeded, reducing repeated attempts on the failed link.
- Throughput cards now say they report detected uplink adapter totals; they are not a proxy-relay traffic meter.
- The installer build can sign bundled EXE/DLL/PYD files and the final installer when `NETFUSION_SIGN_CERT_THUMBPRINT` points to a certificate with a private key in `CurrentUser\My`. Unsigned builds are identified as such.
- Version and installer metadata are set to `1.0.5`.

## Validation status

- Python source compilation succeeded.
- PowerShell build-script syntax parsing succeeded.
- All 9 proxy scheduler/protocol integration tests passed under the installed Python 3.15 runtime.
- All 21 automated tests passed under the existing project `.venv` (Python 3.15), including Qt adapter-state and mocked proxy-recovery tests.
- A separate PyInstaller onedir bundle was built in `dist-test105` using Python 3.15/PySide6 6.12 with an isolated DLL search path. Its executable passed a launch smoke check and exited through the existing-instance guard; the already installed NetFusion process was left untouched.
- The v1.0.5 x64 Setup installer was compiled successfully to `dist-v1.0.5\installer\NetFusion-Setup-x64.exe` using the existing Python 3.15/PySide6 6.12 environment and Inno Setup 6.7.3. It is version 1.0.5.0, unsigned, and has SHA-256 `85DB0E9165DD31C4418BCCEF0539B8C80E09EB35BB0452473ECEDDB0D4F082DB`.
- The first upgrade from 1.0.2 exposed a real QtCore startup failure: old PyInstaller API-set shim DLLs remained in the install's `_internal` folder. The Inno script now removes that runtime folder before copying the new one. Reinstalled v1.0.5 then launched normally, and the installed folder has zero leftover `api-ms-win-*.dll` shims.
- The final Setup installer is `dist-v1.0.5\installer\NetFusion-Setup-x64.exe`, version 1.0.5.0, unsigned, SHA-256 `F298A8F369EB8A48F6AF3C62EBAD1DA860FA273474D91AF8D7974B60FDF92830`.
- On the live PC with Wi-Fi and Remote NDIS USB tether up, Boost started, the HTTP and SOCKS5 listeners appeared, and system proxy changed to `127.0.0.1:10801`. HTTPS requests through the proxy returned HTTP 200 for example.com, Speedtest, and Microsoft, and Google returned 204. The proxy reported successful sessions on both Wi-Fi and Remote NDIS adapters.
- Stop Boost returned the UI to passive mode, cleared the Windows proxy setting, closed both local listeners, and left both default routes intact. A post-stop direct browser visit was not tested.
- A basic `https://example.com/` page loaded successfully in Chrome while passive. While Boost was active, the same basic page loaded in both Chrome and Brave. This confirms basic navigation only; the Speedtest/Google speed-test checks remain incomplete because the computer-use tool blocked the Speedtest URL. Steam and WARP behavior remain untested. This was not a clean-machine test.
- No public signing certificate or private key is installed. The installer is unsigned; Smart App Control may block it on other PCs. This release is intended for personal/friends use and must be clearly labeled unsigned.
- `build_windows.ps1` now supports a separate output folder and an opt-in existing Python environment. Its default remains the pinned Python 3.14 build. It can sign bundled EXE/DLL/PYD files and the installer when a suitable certificate thumbprint and SignTool are available.
- Chrome and Brave Speedtest behavior, post-Stop browsing, Steam, live WARP coexistence, and more multi-adapter real-network combinations still need a target-PC manual run. The safe example-page checks confirm basic navigation in both browsers during Boost but do not diagnose the reported speed-test failures. Automated local proxy tests do not establish these results.

## Remaining release validation

- Run the full Qt state suite and build on a Windows 10/11 x64 machine where the approved Python build environment can run.
- Connect at least two genuinely independent uplinks, then try different adapter combinations including RNDIS and Bluetooth PAN where available.
- Verify start/stop, adapter loss, proxy recovery, sign-in startup, and uninstall/upgrade on a clean Windows account or VM.
- Repeat Chrome and Brave Speedtest/browser checks under single-link, Boost, and post-Stop conditions. Check Steam separately; apps that ignore the system proxy will not use the engine.
- Measure CPU and memory for an extended passive tray session and concurrent proxy transfers.
- Obtain a publicly trusted OV code-signing identity, sign all bundled code and the installer, and validate Smart App Control on a clean Windows device before publishing an installer as trusted.

## Product limits

NetFusion distributes separate TCP connections among uplinks; it does not split one TCP connection or one single-stream download. True single-flow bonding generally needs a remote aggregation server and a compatible client tunnel. An adapter is a candidate only when Windows exposes it as a separate usable IPv4 route; two adapters can still share the same upstream internet connection.
