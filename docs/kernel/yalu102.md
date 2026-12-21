# Yalu102 (CVE-2017-2370)

> The iOS 10.x jailbreak (Luca Todesco / qwertyoruiopz) built on a copyin length-confusion heap overflow in XNU's `mach_voucher_extract_attr_recipe_trap`, analyzed publicly by Google Project Zero.

## Mechanism

!!! note "Invariant: the byte count copied from userspace must match the allocation"
    A Mach trap (`mach_voucher_extract_attr_recipe_trap`) allocates a kernel buffer sized from one value but, due to a copy-paste refactoring error, performs `copyin()` using an *unindirected, attacker-controlled* size argument instead of the previously-read, bounded size. The result is a classic **copy-length mismatch heap buffer overflow**: more attacker bytes are written than the allocation holds.

    Because it is a standard Mach syscall reachable from sandboxed/unprivileged contexts (only a valid voucher port is needed), the bug crosses the user→kernel boundary with no special privilege. The exploit demonstrates how a *linear, controlled* heap overflow becomes full kernel R/W by corrupting Mach port machinery — overwriting an out-of-line (OOL) port array and a preallocated port's trusted size field (`ikm_size`) so the kernel mis-sizes subsequent messages, yielding a fake, attacker-controlled Mach port.

## Walkthrough

!!! warning "High-level, from the Project Zero writeup"
    1. From an unprivileged process, invoke the vulnerable voucher trap to allocate a kernel buffer and overflow out of it with controlled data. Map/unmap userspace pages so the kernel's over-read stops at a predictable boundary, controlling overflow length.
    2. Place the overflow so it overwrites an **OOL ports array** in an adjacent message, inserting a pointer to a fake Mach port whose contents live in userspace.
    3. Receive the message to obtain a send right to the fake port; its fields are now attacker-controlled.
    4. Re-type the fake port (e.g. as a clock port) and abuse `clock_sleep_trap()` to brute-force / leak a kernel pointer; then shape it into a fake task port to read memory (`pid_for_task`-style), scanning backward to find the kernel text base and **break KASLR**.
    5. With a fake task port providing arbitrary kernel read/write, escalate and install the jailbreak's patches.

## Detection

!!! note "Mobile/EDR context"
    On managed Apple fleets the practical signals are indirect:

    - **Jailbreak/integrity attestation** (MDM, DeviceCheck, app-side checks) failing — unexpected root, disabled code-signing/AMFI, or filesystem remount.
    - Crash logs referencing `mach_voucher_extract_attr_recipe` faults or Mach port / message corruption panics on pre-fix builds.
    - Devices stuck on iOS ≤ 10.2 long after patches shipped, plus sideloaded jailbreak IPAs.

## Mitigation

- Apple fixed the underlying bug; **update to a patched iOS release** (fixed in the iOS 10.2.1 timeframe). The class is closed by copying the correctly-bounded size.
- Defense in depth that hardens this exploit class on later iOS: `zone_require` / kalloc zone separation, PAC (pointer authentication), and tighter Mach port reference handling that resist port-fakery from a single overflow.
- Enforce up-to-date OS via MDM minimum-version policies and jailbreak detection for sensitive apps.

## References

- [Project Zero — Exception-oriented exploitation on iOS (CVE-2017-2370)](https://projectzero.google/2017/04/exception-oriented-exploitation-on-ios.html)
- [The iPhone Wiki — Yalu](https://www.theiphonewiki.com/wiki/Yalu)
- [Project Zero — A survey of recent iOS kernel exploits](https://projectzero.google/2020/06/a-survey-of-recent-ios-kernel-exploits.html)
