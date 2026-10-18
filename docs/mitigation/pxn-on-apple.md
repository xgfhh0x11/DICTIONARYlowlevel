# PXN (Privileged Execute Never) on Apple

> The ARM page-attribute that forbids privileged (kernel/EL1) execution of user-mapped pages — Apple's SMEP-equivalent that breaks the classic "redirect the kernel into a userspace payload" (ret2usr) pattern.

## Mechanism

!!! note
    PXN ("Privileged eXecute Never") is a **per-page translation-table
    attribute** in the ARM MMU. When a page is marked PXN, the processor will
    fault if it tries to **fetch and execute** an instruction from that page
    while running at a **privileged exception level** (EL1, the kernel). User
    pages are mapped PXN-from-the-kernel's-view, so even if an attacker corrupts
    a kernel function pointer to aim at a buffer they control in userspace, the
    instruction fetch faults instead of running attacker code in ring-0.

    This is the conceptual twin of x86
    [SMEP](supervisor-mode-execution-prevention.md): the security boundary is
    "privileged code never executes unprivileged pages." It complements
    [PAN / Privileged Access Never](arm-privileged-access-never.md) (the
    data-side, SMAP-equivalent control) and the generic
    [ARM Privileged Execute Never](arm-privileged-execute-never.md) primitive.
    The boundary holds because the *attribute is enforced in hardware on every
    fetch* and the page tables that carry it live in memory the kernel itself
    protects.

On Apple silicon, PXN is one layer inside a deeper stack. Apple's MMU is also
configured so that **privileged code cannot be mapped from physical memory
outside a protected region**, and writable mappings of kernel code are
disallowed — a W^X discipline enforced by Kernel Integrity Protection (KIP),
the Page Protection Layer (PPL), and the Secure Page Table Monitor (SPTM),
which run at a higher privilege than the kernel and guard the page tables that
carry the PXN/AP bits.

## Walkthrough

This is conceptual; it describes why an attack *fails*, not how to mount one.

1. A memory-safety bug gives an attacker control of a kernel indirect-branch
   target (a function pointer, vtable slot, or saved return address).

2. **Pre-PXN era:** the classic move was *ret2usr* — point that target at a
   payload sitting in ordinary user memory, which the kernel could fetch and
   execute, sidestepping the difficulty of placing code in kernel space.

3. **With PXN:** user pages carry the PXN attribute from the kernel's
   translation regime. The first instruction fetch into the user payload raises
   a permission fault, and the kernel takes a panic rather than executing
   attacker-controlled bytes.

4. Attackers therefore pivot to **code-reuse** entirely within already-executable
   kernel text — ROP/JOP — or to first
   defeating the page-table protections. PXN does not stop those; it removes the
   cheapest path.

!!! warning
    PXN only blocks *execution* of unprivileged pages. It does nothing against
    reuse of existing kernel-resident gadgets, against data-only attacks, or
    against an attacker who can flip page attributes. On Apple silicon those
    follow-on avenues are what KIP/PPL/SPTM, pointer authentication, and
    read-only page tables are meant to close.

## Detection

PXN is preventive, so the host signal is a **fault/panic**, not a log of
benign activity. On Apple platforms a ret2usr-style attempt manifests as a
kernel panic with an instruction-abort/permission-fault on a user virtual
address while in EL1. Panic logs that show privileged execution faulting on
user-range addresses, repeated boot-time panics, or unexpected kernel
instruction-abort exceptions are the telemetry a defender correlates. EDR/MDM
fleet telemetry that surfaces panic reports and crash signatures is the
practical collection point.

## Mitigation

PXN *is* the mitigation; the defender's job is deployment and not regressing it:

- **Keep it on.** PXN is enabled by default in modern ARMv8 kernels and on
  Apple silicon; ensure custom/embedded kernels build with privileged-execute-never
  for user mappings and do not create privileged executable mappings of writable
  memory.
- **Layer it.** Pair PXN with [PAN](arm-privileged-access-never.md) (data side),
  read-only page tables, [Pointer Authentication](arm-pointer-authentication.md),
  and W^X enforcement so that defeating PXN alone does not yield code execution.
- **Known-bypass caveats:** PXN is bypassed not by attacking the bit but by
  *avoiding* it — kernel-resident gadget reuse, data-only exploitation, or
  subverting the page tables to clear the attribute. Treat PXN as one plank,
  not the hull.

## References

- [ARM Privileged Execute Never (this KB)](arm-privileged-execute-never.md)
- [Apple Platform Security — Operating system integrity](https://support.apple.com/guide/security/operating-system-integrity-sec8b776536b/web)
- [Kernel Self-Protection — The Linux Kernel documentation](https://www.kernel.org/doc/html/latest/security/self-protection.html)
- [Exploit Methods / Userspace execution — Linux Kernel Security Subsystem (kernsec.org)](http://www.kernsec.org/wiki/index.php/Exploit_Methods/Userspace_execution)
