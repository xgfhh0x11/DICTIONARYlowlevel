# ziVA (iOS 10.3.1, AppleAVE)

> Adam Donenfeld's (Zimperium) fully-chained iOS ≤ 10.3.1 kernel exploit, abusing memory-corruption bugs in the AppleAVE (AVEVideoEncoder) driver plus an IOSurface race to reach arbitrary kernel read/write and root.

## Mechanism

!!! note "Invariant: a kernel driver must validate every user-supplied handle, pointer, and size"
    `AppleAVE`/`AVEVideoEncoder` is an IOKit media driver reachable from app context. The chain exploits a family of bugs where the driver **trusts userspace-supplied values** — handles, pointers, and sizes passed across the IOKit boundary — without validating them, producing memory corruption (CVE-2017-6989, 6994, 6995, 6996, 6997, 6998, 6999). A separate **IOSurface race condition** (CVE-2017-6979) leaves a partially-initialized surface object reachable when `IOSurface::init` fails: the attacker can bump its refcount to keep the broken object alive while controlling corrupted properties (e.g. an out-of-range width), which downstream code processes into a heap overflow.

    The conceptual boundary failure: a sandboxed app should never be able to make the kernel dereference an app-chosen pointer or trust an app-chosen length. Chaining several such primitives upgrades limited corruption into a generic arbitrary read/write and ultimately kernel control.

## Walkthrough

!!! warning "High-level, from the public Zimperium writeup / PoC README"
    1. From an unprivileged app, open the AppleAVE user client and drive encode operations with crafted parameters.
    2. Trigger the IOSurface init-failure race (CVE-2017-6979) to retain a corrupted surface whose properties (e.g. width = -1) the driver later treats as valid, causing controlled heap corruption.
    3. Use the AVEVideoEncoder memory-corruption bugs to leak kernel pointers (defeating KASLR) and to corrupt adjacent kernel objects.
    4. Chain the leaked addresses and corruption primitives into a stable **arbitrary kernel read/write**.
    5. With kernel R/W, patch credentials / sandbox state to achieve **root** and kernel-level control.

## Detection

!!! note "Mobile/EDR context"
    - **Crash/panic logs** referencing `AppleAVE`, `AVEVideoEncoder`, or `IOSurface` faults on pre-fix builds (iOS ≤ 10.3.1) — repeated user-client crashes are a strong signal.
    - MDM **integrity/jailbreak attestation** failures: unexpected root, AMFI/code-signing disabled, filesystem remount.
    - Apps making unusual volumes of AppleAVE/IOSurface IOKit calls; sideloaded PoC binaries (e.g. `ziVA`).
    - Devices remaining on iOS ≤ 10.3.1 after the May 2017 fixes shipped.

## Mitigation

- Apple patched all eight CVEs ("multiple memory corruption issues addressed with improved memory handling") in the iOS 10.3.2-era update — **update to a patched release**.
- Platform hardening that resists this class on later iOS: stricter IOKit user-client argument validation, IOSurface refcount/lifecycle fixes, `zone_require`, PAC, and PPL.
- Enforce minimum-OS-version and jailbreak-detection policies via MDM for sensitive deployments; restrict installation of unsigned apps.

## References

- [Zimperium — ziVA: iOS Video Audio Kernel Exploit](https://zimperium.com/blog/ziva-video-audio-ios-kernel-exploit)
- [SecurityWeek — PoC Released for Dangerous iOS Kernel Exploit](https://www.securityweek.com/poc-released-dangerous-ios-kernel-exploit/)
- [GitHub — doadam/ziVA](https://github.com/doadam/ziVA)
