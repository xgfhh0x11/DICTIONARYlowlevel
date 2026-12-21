# Windows Kernel race-condition EoP 0-day (CVE-2025-62215)

> A Windows Kernel race condition on a shared resource that leads to a double free, allowing a low-privileged local user to elevate to SYSTEM; patched November 2025 and exploited in the wild.

## Mechanism

!!! note "Bug class / invariant"
    CVE-2025-62215 is a **race condition (CWE-362)** on a shared kernel resource that degenerates into a **double free (CWE-415)**. The violated invariant is *exclusive ownership of a freed allocation*: when two threads operate on the same kernel object without proper synchronization, the object's reference/ownership state can be observed inconsistently, so the same memory block is released twice. A double free hands an attacker a use-after-free-style condition — once the block is back on a freelist it can be reallocated with attacker-controlled contents, and the second free (or a subsequent use of the stale pointer) operates on memory the attacker now controls. From there the standard kernel-corruption-to-SYSTEM path applies. Per NVD: *"Concurrent execution using shared resource with improper synchronization ('race condition') in Windows Kernel allows an authorized attacker to elevate privileges locally."*

## Walkthrough

Conceptual, drawn from the public NVD/MSRC advisory and CISA KEV listing. Microsoft does not publish exploit internals and none are reproduced here.

1. **Establish a foothold.** The CVSS vector `AV:L/AC:H/PR:L` means the attacker already runs code as a low-privileged local user; no remote step and no user interaction (`UI:N`) is involved.

2. **Drive concurrent access.** The exploit spins up multiple threads that repeatedly exercise the same kernel code path so two of them touch the shared resource in an overlapping window — the "race." `AC:H` reflects that the timing window is narrow and the attacker must loop to win it.

    ??? example "Conceptual race shape"
        ```text
        Thread A:  reference object  ----+
                                          (overlap window)
        Thread B:  reference object  ----+----> both proceed to free
        result:    object freed twice  -> dangling/reusable allocation
        ```

3. **Win the race -> double free.** The desynchronized state causes the same allocation to be freed twice, putting a reusable/dangling chunk into play.

4. **Reclaim and corrupt.** Between the two frees the attacker sprays controlled objects to reoccupy the chunk, so the dangling reference now points at attacker-shaped data — converting the double free into a controllable kernel write/UAF.

5. **Escalate.** The corrupted state is leveraged for an arbitrary read/write and ultimately token theft or other SYSTEM-level takeover.

!!! warning
    This CVE is listed in **CISA's Known Exploited Vulnerabilities** catalog (federal remediation due 2025-12-03), confirming active in-the-wild exploitation.

## Detection

- **Patch-state monitoring:** confirm the November 2025 cumulative update is installed across Windows 10 (1809/21H2/22H2), Windows 11 (22H2–25H2) and Server 2019/2022/2025; absence on internet-reachable or shared hosts is the primary risk indicator.
- **Behavioural EDR:** a low-privileged process spawning many tight-looping threads that hammer one syscall/IOCTL path, immediately followed by a child or token change running as `NT AUTHORITY\SYSTEM`, is a strong race-exploit signal.
- **Integrity-level jumps:** alert on a process whose integrity/token transitions from Medium/Low to System without a legitimate service path.
- **Crash telemetry:** double-free attempts that lose the race tend to produce pool/UAF bugchecks; cluster repeated kernel crashes from the same parent process.

## Mitigation

- **Apply the November 2025 Patch Tuesday update** — the definitive fix.
- Enforce **least privilege**; the bug requires local code execution, so reducing what untrusted users/processes can run shrinks the attack surface.
- Deploy **VBS/HVCI and Credential Guard** so a kernel-write primitive is harder to monetize into credential theft.
- Use **application control (WDAC/AppLocker)** and EDR to block the unprivileged loader/exploit binary from running in the first place.

## References

- [NVD — CVE-2025-62215](https://nvd.nist.gov/vuln/detail/CVE-2025-62215)
- [Microsoft Security Response Center — CVE-2025-62215](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2025-62215)
- [CISA Known Exploited Vulnerabilities Catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve=CVE-2025-62215)
- [Fidelis Security — CVE-2025-62215 analysis](https://fidelissecurity.com/vulnerabilities/cve-2025-62215/)

## See also

- [eprocess-token-stealing.md](eprocess-token-stealing.md)
- [access-token-theft-via-arbitrary-kernel-r-w.md](access-token-theft-via-arbitrary-kernel-r-w.md)
