# NetFusion v1.1.0 independent review gate

The pre-release review identified the following defects. They have been corrected with regression tests; the integrated post-fix run passed 462 tests plus 105 subtests with warnings treated as errors. Independent re-review is a separate gate. Final re-review also added regressions for orderly TCP write-half-close during DNS, empty/truncated recovery journals, and synthetic TUN DNS endpoints taking priority over private-subnet bypass. These are corrected before the reviewed rebuild. Earlier passing tests did not establish correctness before these regressions existed.

## Networking

- NET-01: DNS policy and connector resolved independently, allowing a loopback policy answer to be replaced by a public answer on an unpinned socket. Resolve once and carry validated candidates through routing and dialing.
- NET-02: UDP tried only one compatible address per adapter. Try remaining compatible IPv4/IPv6 candidates after immediate local failures.
- NET-03: TCP DNS could retain retired request threads/client slots across Stop. Bound global workers and cancel consumers without waiting for uncancellable OS lookup completion.
- NET-04: Least-loaded selection did not reserve pending dials atomically. Include pending connections, release on fallback/cancel and transfer ownership without double accounting.
- NET-05: Primary bypass retained a retired source after address renewal. Refresh only the captured interface; invalidate missing primary rather than silently switching bypass to another uplink.
- Reject explicit HTTP destination port zero rather than substituting port 80.

## Proxy recovery and TUN

- Historical nonzero guardian exit must not permanently prevent Stop/Exit after the owned proxy and journal are verifiably cleared. Unresolved/corrupt journals must still fail closed.
- Recheck ProxyServer ownership after reading ProxyEnable immediately before recovery mutation; do not disable a newly activated third-party proxy.
- Captured bypass DNS must follow bypass routing rather than unconditional aggregation DNS hijack.
- Ordinary aggregation DNS bootstrap must not remain limited to the startup primary's IP family.
- TUN startup read-back must verify complete capture coverage, not merely one broad prefix per family.

## Packaging fixes

- Runtime acquisition rejects the project root/ancestors, overlapping cache paths and unvalidated nonempty destinations before downloads; replacement is limited to verified runtime inventories with no unrelated entries.
- Packaging verifies linked-module source completeness and Go h1 pins against the trusted binary, not only a self-declared manifest.
- The packager loads its runtime-verification sibling by exact path when executed through the isolated PyInstaller spec. A clean-interpreter regression checks this path.

## Qualification boundaries

Only one physical WAN was available; no independent-WAN throughput gains are established. Elevated live TUN routing remains untested. Runtime config checks and harmless subprocess ownership tests are not substitutes for those checks.
