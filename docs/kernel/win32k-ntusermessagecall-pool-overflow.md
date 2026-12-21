# Win32k NtUserMessageCall pool UAF (MS15-061)

> A win32k.sys use-after-free caused by a missing window-class lock around a user-mode callback on the `xxxSetClassLong` / message-dispatch path; the same family (CVE-2015-2360) was used by the Duqu 2.0 malware platform for local privilege escalation.

## Mechanism

!!! note
    win32k repeatedly transitions to user mode via callbacks (a legacy of win32k having originally run in user mode). The safety invariant: *any kernel object still needed after a callback must be reference-locked across that callback*.

    MS15-061 covers a set of class-data routines (`xxxSetClassLong` and the related `xxxSetClassData` → `xxxSetClassCursor` → `xxxSetClassIcon` chain) that invoke user-mode callbacks **without first locking the window kernel class object**. During the callback, an attacker — reaching these paths through window-message dispatch such as `NtUserMessageCall` / `xxxSendMessage` — destroys the class or the associated object. The kernel resumes and operates on freed pool memory: a **use-after-free** in the kernel pool.

    Because the freed allocation can be reclaimed with attacker-shaped data before the dangling use, the UAF becomes a controlled corruption primitive rather than a crash, escalating to `NT AUTHORITY\SYSTEM`.

## Walkthrough

Conceptual reproduction based on the NCC Group MS15-061 writeup. Logical steps only.

!!! warning
    Outline of a long-patched (June 2015) bug for defenders. No pool offsets, tags, or weaponized sequences.

**Step 1 — Reach the unlocked callback path.**
Drive window-message dispatch (via the `NtUserMessageCall` / `xxxSendMessage` family) into a class-data update (`xxxSetClassLong` and friends) that performs a user-mode callback without locking the class object.

**Step 2 — Free during the callback.**
From the user-mode callback, destroy the window or class so its backing pool allocation is freed while the kernel still holds a reference to it.

**Step 3 — Reclaim the freed pool block.**
Spray controlled allocations of matching size so the freed block is re-occupied with attacker data. See [heap grooming / feng shui](../primitive/heap-grooming-feng-shui.md) and [kernel Low Fragmentation Heap exploitation](kernel-low-fragmentation-heap-exploitation.md).

**Step 4 — Dangling use becomes a primitive.**
The kernel resumes and dereferences the freed-then-reclaimed object, giving the attacker a controlled write (and from there, read/write). See [use-after-free](../primitive/use-after-free.md).

**Step 5 — Privilege escalation.**
Kernel read/write is used to perform a token swap, replacing the current process token with the `SYSTEM` token. This is the LPE stage observed in the Duqu 2.0 platform (CVE-2015-2360).

## Detection

- **Anomalous message-dispatch sequencing.** Class-data updates (`SetClassLong*`) invoked through message callbacks from an untrusted process, with object destruction occurring inside the callback.
- **`win32k.sys` pool bugchecks** (e.g. pool corruption / special-pool faults) referencing class-handling routines indicate failed exploitation; enable Special Pool / Driver Verifier on win32k in test environments to surface the UAF deterministically.
- **Kernel pool spray indicators.** Bursts of identically sized kernel allocations from a GUI process immediately after triggering a class-data callback.
- **Threat-intel correlation.** Duqu 2.0 used this LPE inside a stealthy, memory-resident toolkit; pair host signals with Kaspersky's Duqu 2.0 indicators.

## Mitigation

- **Apply MS15-061** (June 9, 2015). The fix adds explicit class lock/unlock around the affected `xxxSetClass*` callbacks so the class object cannot be freed during the user-mode transition.
- **Win32k syscall filtering** for processes that do not need GUI syscalls removes reachability of these paths. See [Disable Win32k system calls](../mitigation/disable-win32k-system-calls.md).
- **Driver Verifier / Special Pool** on win32k in test/hunt environments converts silent UAFs into immediate, attributable bugchecks.
- **Defense in depth.** Up-to-date platforms (the bug predates current win32k hardening), credential-theft monitoring, and least-privilege limit the impact of the final token-swap stage.

## References

- [Exploiting MS15-061 Use-After-Free Windows Kernel Vulnerability — NCC Group](https://www.nccgroup.com/research-blog/exploiting-ms15-061-use-after-free-windows-kernel-vulnerability/)
- [Microsoft Security Bulletin MS15-061 — Microsoft Learn](https://learn.microsoft.com/en-us/security-updates/securitybulletins/2015/ms15-061)
- [Duqu 2.0 Win32k Exploit Analysis — Virus Bulletin 2015 (Oh / Florio)](https://www.virusbulletin.com/uploads/pdf/conference_slides/2015/OhFlorio-VB2015.pdf)
- [Exploiting MS15-061 by Reverse Engineering Win32k.sys — r00tkitsmm](https://r00tkitsmm.github.io/fuzzing/2024/04/01/explitingwind32k.html)
