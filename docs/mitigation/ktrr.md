# KTRR (Kernel Text Read-Only Region)

> Apple's A10+ hardware-enforced kernel code integrity: the memory controller and CPU cores lock kernel text and read-only data immutable after boot, preventing — not just detecting — runtime patching.

## Mechanism

!!! note "Security invariant"
    KTRR enforces, **continuously and in hardware**, that a defined physical range covering kernel `__TEXT` and read-only data can never be written and that instruction fetch is constrained to that range once the MMU is enabled. Unlike its software predecessor `kpp.md`, which periodically *checked* kernel integrity and could be raced, KTRR is enforced by the memory controller and per-core registers on every access. This closes the check-then-use timing window entirely: a write that targets locked kernel text is *rejected at the silicon level* before it can take effect. That is the qualitative jump — moving from a detective monitor to a preventive, non-bypassable-by-timing guarantee.

The result is a true hardware W^X for kernel code: even an attacker with a kernel-mode write primitive cannot patch kernel instructions or flip protected read-only data, removing the most direct path from a memory-corruption bug to persistent code execution in the kernel.

## Walkthrough

KTRR composes two hardware primitives that reinforce each other:

1. **Memory-controller read-only region (RoRgn / AMCC).** The DRAM memory controller (referred to as AMCC in public research) exposes MMIO registers describing a region by **start**, **end**, and **lock** fields. Start/end define the page range to protect; once set, the controller rejects all writes to physical addresses inside that range. The **lock** bit, once asserted, prevents the start/end/lock fields themselves from being changed until the next reset. This catches writes regardless of which translation or master issued them. See `amcc-rorgn.md`.
2. **Per-core KTRR registers.** Each CPU core carries registers that restrict instruction fetch to the protected range when the MMU is on, so even if execution were redirected, it cannot fetch instructions from outside the locked kernel text.

!!! note "Boot-time lockdown"
    The protection is established **late in kernel boot — after the kernel has finished any legitimate self-modification/initialization, but before any untrusted userland code runs**. At that point the RoRgn and KTRR registers are programmed and the lock bits are set. Because the lock is sticky until reset, no app- or kernel-level exploit running afterward can widen, move, or disable the region.

!!! note "Successor: CTRR"
    On A12 and later, Apple ships **CTRR (Configurable Text Read-only Region)**, a more configurable evolution that achieves the same hardware-enforced read-only kernel text with finer control. The defensive guarantee is the same: hardware refuses writes to locked kernel code/RO data. See `ctrr.md`.

??? example "Residual bypass classes (high level, publicly documented)"
    KTRR protects *kernel text and the specified read-only physical range* — it does not by itself protect everything an exploit might want:
    - **Targets outside the region.** Mutable kernel data, page tables not covered by the locked range, and writable function-pointer tables remain corruptible; data-only and control-flow-hijack techniques can avoid touching locked text. Complementary mechanisms (page-table monitors such as PPL/SPTM, and PAC for pointers) address these.
    - **Coprocessors and alternate masters.** Research has explored reaching protected physical memory through paths that do not go through the same enforcement (e.g. coprocessor DMA), motivating Apple's later, broader page-table monitors (PPL, then SPTM).
    - **Pre-lockdown windows.** Anything that subverts the boot chain *before* the lock is asserted is outside KTRR's threat model and is the domain of Secure Boot.

## Detection

- **SoC generation.** KTRR is present on A10/A11-class devices; A12+ use `ctrr.md`. Earlier A7–A9 devices rely on the software monitor `kpp.md`. Identifying the SoC indicates the active mechanism.
- **Register/MMIO inspection (research).** On research-enabled hardware, the AMCC RoRgn start/end/lock registers and per-core KTRR registers can be read to confirm the region is programmed and locked; public kernel-debugger projects built their access around defeating exactly these registers.
- **Behavioural signal.** An attempted write into the locked region faults/aborts rather than succeeding silently — a strong indicator the enforcement is live.

## Mitigation

- **Keep it enabled; never ship research configurations to production.** KTRR/CTRR is on by default on supported devices and should not be disabled outside controlled debugging.
- **Layer the protections KTRR does not cover.** Pair hardware kernel-text lockdown with page-table monitors (PPL/SPTM), pointer authentication (`arm-pointer-authentication.md`, `arm-pacbti.md`), and read-only-after-init data (`read-only-after-init.md`) so that corruption cannot pivot to data-only or control-flow attacks around the locked region.
- **On the newest silicon**, tag-based memory safety (`memory-integrity-enforcement-enhanced-mte.md`) further constrains the memory-corruption primitives an attacker would use to reach any kernel target.

## References

- [KTRR — Siguza's Blog](https://blog.siguza.net/KTRR/)
- [KTRW: The journey to build a debuggable iPhone — Google Project Zero](https://projectzero.google/2019/10/ktrw-journey-to-build-debuggable-iphone.html)
