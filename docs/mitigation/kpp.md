# KPP (Kernel Patch Protection / WatchTower)

> Apple's first-generation kernel integrity monitor (A7–A9): a privileged TrustZone/EL3 watcher that periodically hashes kernel text and read-only data to detect — but not prevent — runtime patching.

## Mechanism

!!! note "Security invariant (and its limit)"
    KPP, internally called **WatchTower**, attempts to enforce the invariant that the kernel's executable text and constant/read-only sections remain byte-for-byte identical to what was loaded at boot. The crucial limitation — the heart of why KPP is weaker than its successors — is that it enforces this invariant **detectively and periodically**, not **preventively and continuously**. KPP runs in a higher privilege level (EL3 / TrustZone monitor) and samples the kernel's state at certain moments; it raises the bar by removing the ability to *permanently* patch kernel code, but it cannot close the window between two checks.

Because EL1 (the kernel) cannot reprogram or pause an EL3 monitor, KPP made naive "patch the kernel and leave it patched" jailbreak techniques unreliable: a persistent modification to kernel text would eventually be observed and the device would panic. The bar it raised was modest but real — exploits had to either avoid touching protected regions or restore them between checks.

## Walkthrough

At a high level, WatchTower operates as follows:

1. **Entry into the monitor.** Control reaches the EL3 monitor at specific privileged events (for example certain exception/trap paths). At these moments the monitor saves sensitive EL1 system registers and the kernel's state.
2. **Integrity hashing.** The monitor iterates over the kernel image and loaded kexts, walking each `__TEXT` segment and constant/read-only (`__const`) section, and computes cryptographic checksums (a BLAKE-family hash) over them. Reference hashes are kept in EL3 memory inaccessible to EL1.
3. **Verification.** Computed hashes are compared against the stored reference values. A mismatch — i.e. evidence that kernel code or read-only data was modified — triggers a panic rather than silent continuation.

!!! warning "Why KPP is bypassable in principle"
    KPP is a **check-then-use** design with an inherent timing gap. An attacker who can execute in the kernel can: (a) patch kernel code, (b) perform the privileged operation that required the patch, and (c) restore the original bytes — all before the next monitor pass observes the change. Because the monitor only samples state at discrete moments, a sufficiently fast or carefully sequenced manipulation is never caught. Publicly documented work demonstrated practical KPP defeats by manipulating the conditions under which the monitor runs and races against its checks.

??? example "Documented gaps and the hardware response"
    - **Unchecked sections.** Early KPP did not cover every sensitive region. A notable case: the `__got` (global offset table) was initially outside KPP's coverage and was abused by a public jailbreak; Apple later brought it under protection.
    - **Coverage vs. enforcement.** Even with complete coverage, the fundamental periodic-sampling weakness remained. This is why Apple replaced the software monitor with hardware enforcement (`ktrr.md`) on A10 and later: instead of *detecting* a modification after the fact, the memory controller *rejects* the write outright, eliminating the timing window entirely.

!!! note "Contrast: Windows PatchGuard"
    The general concept of a privileged software watcher that periodically validates kernel integrity also appears on Windows as **Kernel Patch Protection (PatchGuard)**, which periodically checks structures such as the SSDT and kernel code. Like KPP, PatchGuard is a detective, periodic mechanism and shares the same structural limitation; modern Windows pairs it with hypervisor-enforced code integrity for stronger, continuous guarantees. Apple's lineage moved instead to memory-controller enforcement.

## Detection

- **Generation / SoC check.** KPP/WatchTower is associated with A7–A9-class devices; A10 and later use the hardware `ktrr.md` (and A12+ `ctrr.md`) mechanisms instead. Identifying the SoC generation indicates which scheme is in force.
- **Behavioural signal.** On a KPP-protected device, a persistent unauthorized modification to kernel text or `__const` manifests as a kernel panic flagged by the monitor — a telemetry indicator that integrity verification fired.
- Research builds and public writeups document the EL3 monitor's hash-based verification; on production devices the monitor itself is not directly observable from EL1 by design.

## Mitigation

- **Prefer hardware enforcement.** KPP is a legacy mechanism; the durable defensive posture is hardware-locked kernel text (`ktrr.md` / `ctrr.md`), where modification is prevented rather than merely detected.
- **Comprehensive coverage.** Any integrity monitor must cover *all* sensitive regions (text, const, GOT/relocation tables, page tables); gaps become exploit targets.
- **Defence-in-depth.** Combine kernel-text integrity with read-only-after-init data (`read-only-after-init.md`), strict kernel W^X (`strict-kernel-rwx.md`), and pointer authentication (`arm-pointer-authentication.md`) so that even a momentary patch window yields no durable, reusable primitive.

## References

- [KTRR — Siguza's Blog](https://blog.siguza.net/KTRR/)
- [Tick (FPU) Tock (IRQ) — xerub (KPP bypass)](https://xerub.github.io/ios/kpp/2017/04/13/tick-tock.html)
- [Kernel Patch Protection — Wikipedia (PatchGuard concept)](https://en.wikipedia.org/wiki/Kernel_Patch_Protection)
