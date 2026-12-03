# NetFusion 1.1.0 qualification status

## Implemented

- Dual-stack, physical/virtual adapter discovery and source/interface-bound TCP health plus native gateway ICMP latency/loss.
- Dynamic weighted round-robin / least-loaded TCP and sticky UDP-flow scheduling; optional host affinity; healthy established flows survive pool updates.
- HTTP forwarding/CONNECT, SOCKS5 CONNECT/UDP ASSOCIATE, strict CIDR and best-effort proxy executable bypass.
- Dedicated DPAPI proxy journals and parent-handle crash guardian, including headless frozen entrypoint and next-launch recovery.
- Explicit sing-box/Wintun TUN lifecycle, source-bound primary bypass, verified startup/readiness and owned-child shutdown containment.
- English tray/dashboard controls, persisted policies, separate adapter/proxy telemetry, opt-in passive sign-in startup.
- Pinned v1.1.0 onedir/portable/English-installer build and hash-verified vendor source companion.

## Verified during development

- Original v1.0.5 baseline: 21 passing unittest tests.
- Real IPv4/IPv6 loopback HTTP/CONNECT/SOCKS TCP/UDP tests, destination pinning and source-IP read-back, malformed-packet rejection, bounded DNS/shutdown tests.
- Real Windows process ownership, DPAPI serialization, registry-double rollback/ownership tests and actual parent-death guardian subprocess tests.
- Real sing-box configuration checks and native Windows Job Object containment/graceful signalling of harmless non-TUN children.
- Read-only live discovery found 17 adapters and one physical dual-stack Wi-Fi uplink. Native gateway ICMP and source-bound TCP probes succeeded for both families.
- Live HTTPS proxy requests to example.com returned HTTP 200 with normal TLS verification. Both normal shutdown and forced parent termination restored the exact three initial WinINet registry values, removed the dedicated lease and closed both local listeners.
- Actual Windows Qt passive render succeeded with isolated settings and no proxy/TUN/startup activation.
- Official Wintun Authenticode is valid; acquired runtime/source files and 93 linked Go dependency archives were hash verified.

Final artifact hashes and final test/build output belong in the release verification report; these development checks do not establish the outstanding qualifications below.

## Still required before claiming full hardware qualification

- **Two independent live WANs:** simultaneous upload/download benchmarks, compare each link alone against aggregation, USB/RNDIS and other adapter combinations, unplug/replug and IP-renumbering with healthy-stream continuity.
- **Elevated live TUN:** actual Wintun creation, capture TCP/UDP/IPv6, DNS, executable/subnet bypass, parent crash and exact owned-route/adapter cleanup. Config and benign-child tests are not this result. No elevated live TUN test was performed in the development session.
- Windows 10 and Windows 11 clean-account/VM install, upgrade, uninstall and passive sign-in tests. A successful build or launch is not an installation test.
- Browser/Steam/QUIC/multi-stream application compatibility, origins sensitive to changing public IPs, VPN/WARP coexistence, sustained CPU/memory and high-concurrency throughput.
- Public signing/reputation and licensing review for redistribution. Unsigned personal test artifacts must not be described as publicly trusted; never disable security controls to run them.

## Scope limits

No remote bonding endpoint, transparent single-flow packet aggregation or migration of TCP sessions from a physically failed WAN is implemented. TUN changes capture coverage, not this limitation. Direct primary bypass remains tied to the pre-captured primary; restart TUN after primary addressing changes. IPv4-only/IPv6-only family availability and DNS egress must be exercised on the intended WAN combination. Gateway ICMP filtering is not proof that a WAN is dead; TCP health decides new-flow eligibility.
