# Kernel Control Flow Guard (kCFG)

> Windows kernel-mode forward-edge control-flow integrity that validates the targets of indirect calls against a bitmap of legitimate function entry points, with the bitmap protected by virtualization-based security.

## Mechanism

!!! note "Security invariant"
    kCFG enforces that every **protected indirect call in the kernel** transfers
    control only to an address that was recorded at compile/link time as a valid
    function entry point. An attacker who corrupts a kernel function pointer (a
    classic *untrusted pointer dereference*, CWE-822) can no longer redirect it to
    an arbitrary gadget or mid-function address: the dispatch routine checks the
    target against a bitmap first and faults
    (`KERNEL_SECURITY_CHECK_FAILURE`) on an invalid one. This raises the bar by
    breaking the forward edge of control-flow hijacking, forcing attackers toward
    valid-target-only call-oriented techniques or data-only attacks.

The strength of kCFG depends on the integrity of the validity bitmap. Under
Virtualization-Based Security the bitmap and dispatch are protected so VTL0 kernel
code cannot simply flip a target to "valid".

## Walkthrough

Drawn from public reversing of the Windows kernel and CFG documentation:

1. **Valid-target bitmap.** The compiler records every legal indirect-call target.
   In the kernel this metadata is represented by `nt!guard_icall_bitmap`: each bit
   indicates whether an aligned address is a valid call target.
2. **Dispatch on indirect calls.** Compiler-instrumented indirect calls route
   through `nt!guard_dispatch_icall`, which looks up the candidate target in the
   bitmap and only proceeds if the bit is set; otherwise it raises a security check
   failure.
3. **VBS enforcement.** The kernel has been compiled with kCFG since Windows 10
   1703 (RS2), but meaningful enforcement requires VBS/HVCI: the hypervisor and
   secure kernel keep the bitmap and CFG machinery out of reach of VTL0 tampering.
   Without VBS, kCFG has only limited functionality.

??? example "Publicly documented bypass classes"
    Forward-edge CFI is coarse-grained, which leaves documented avenues:

    - **Valid-but-unintended targets.** Because the bitmap marks whole functions as
      valid, any sensitive valid function reachable via a corrupted pointer can be
      abused (call-oriented programming), and backward edges (returns) are not
      covered by CFG — addressed instead by kernel shadow stacks (KCET).
    - **Data-only / non-control attacks.** Corrupting data that drives a legitimate
      call rather than the call target itself sidesteps the check.
    - **Coarse granularity.** This is the motivation for **XFG/eXtended Flow Guard**,
      which adds type-based hashing of call signatures for finer matching than a
      bitmap alone. Recent research ("Out Of Control: How KCFG and KCET Redefine
      Control Flow") explores the interaction of these mechanisms.

## Detection

- **Posture:** confirm VBS/HVCI is on (`msinfo32` → Device Security / *Virtualization-based
  security*; `Get-CimInstance Win32_DeviceGuard`). kCFG enforcement tracks VBS state.
- **Symbols:** presence of `nt!guard_dispatch_icall` and `nt!guard_icall_bitmap`
  in the loaded kernel indicates a CFG-instrumented build.
- **Telemetry:** bugchecks / `KERNEL_SECURITY_CHECK_FAILURE` (0x139) and security
  audit events on failed indirect-call validation are signals of a blocked
  control-flow hijack attempt.

## Mitigation

- Enable **VBS and HVCI** so kCFG is actually enforced and its bitmap is
  hypervisor-protected.
- Layer with **KCET / kernel shadow stacks** to cover the backward edge that CFG
  does not, and prefer builds using **XFG** where available for finer-grained
  forward-edge checks (`windows-kernel-cfg.md`, `kernel-control-flow-integrity.md`,
  `control-flow-guard.md`).
- Combine with **KDP** (`kernel-data-protection.md`) and KASLR
  (`kaslr-kernel-heap-aslr.md`) so data-only and address-guessing fallbacks are
  also constrained.
- Keep third-party drivers CFG-compatible; non-instrumented modules weaken the
  overall guarantee.

## References

- [Exploring Control Flow Guard in Windows 10 (Trend Micro)](https://documents.trendmicro.com/assets/wp/exploring-control-flow-guard-in-windows10.pdf)
- [Examining XFG — Connor McGarr](https://connormcgarr.github.io/examining-xfg/)
- [Out Of Control: How KCFG and KCET Redefine Control Flow (Black Hat USA 2025)](https://i.blackhat.com/BH-USA-25/Presentations/USA-25-McGarr-Out-Of-Control-KCFG-And-KCET.pdf)
- [Bypassing Windows Kernel Mitigations: Overview (hackyboiz)](https://hackyboiz.github.io/2024/12/08/l0ch/bypassing-kernel-mitigation-part1/en/)
