# PAN (Privileged Access Never) on Apple

> ARM's hardware equivalent of Intel SMAP: a PSTATE bit that faults when privileged (kernel/EL1) code touches user-accessible (EL0) memory, present on Apple A10 and later to blunt kernel exploits that pivot through user-controlled buffers.

## Mechanism

!!! note "Why it works"
    Many kernel exploits trick privileged code into dereferencing a pointer the
    attacker controls in **user space** — turning a kernel bug into execution of
    user-staged data or structures. PAN removes that shortcut.

    PAN is governed by the **PSTATE.PAN** bit. When it is set, the architectural
    permission check (`AArch64.CheckPermission()`) treats *any* privileged data
    access from EL1 to a virtual address that is accessible at EL0 as a
    **Permission fault**. So the kernel can no longer silently read or write a
    page that user mode can also reach; it must *explicitly* drop PAN for the
    brief window where it intends to copy data across the boundary.

    The boundary holds because PAN is enforced in hardware on the page-permission
    bits and is the privileged-data analogue of [SMAP](arm-privileged-access-never.md).
    Legitimate user/kernel data transfer is funneled through audited **uaccess
    windows** (e.g. `copyin`/`copyout`-style routines) that clear PAN, do the
    copy, and restore it — so an unexpected EL1 access to an EL0 page outside
    those windows faults instead of succeeding.

## Walkthrough

Conceptual, from public ARM/Apple/Linux descriptions:

**1. Steady state — PAN set.** While running normal kernel code, PSTATE.PAN = 1.
A stray kernel dereference of a user pointer faults rather than reading
attacker data.

**2. Controlled crossing.** A copy primitive opens a narrow window:

```text
; conceptual uaccess window
MSR   PAN, #0        ; clear PAN: permit EL1 -> EL0 access
; ... bounded copyin/copyout ...
MSR   PAN, #1        ; restore PAN
```

**3. The execute-only gap (a known bypass).** PAN gates *data* access by
permission, but the Siguza analysis shows **execute-only (`--x`)** user mappings
were still readable from EL1 without tripping PAN — a privileged read of such a
page does not fault, so an attacker can stage data in execute-only user memory
to sidestep the check.

??? example "Why kernel reads are the soft spot"
    PAN restricts privileged access by user-reachability, but the permission
    model does not block all kernel-side reads for every mapping type. Conflicts
    between mitigations — here execute-only memory vs. PAN — created a window
    where one security feature undermined another.

## Detection

- **Permission-fault panics in kernel context.** A PAN-induced fault on an EL1
  access to an EL0 address (kernel data-abort with a user VA) is a strong signal
  that kernel code was steered toward a user-controlled pointer — i.e. an active
  kernel exploit attempt.
- **Panic-log / crash-report analysis.** On Apple platforms, kernel panic logs
  capturing the faulting address and access type let defenders distinguish PAN
  violations from ordinary faults.
- **Anomalous uaccess patterns.** Unexpectedly long or frequent PAN-clear
  windows, or PAN being cleared outside known copy routines, indicate tampering
  with the boundary.

## Mitigation

PAN *is* a platform hardening; for defenders the job is keeping it intact.

- **Keep PAN enabled and windows minimal.** Ensure kernel code only clears PAN
  inside audited copy primitives and restores it immediately; never leave PAN
  cleared across attacker-influenced operations.
- **Close the execute-only gap.** Avoid or carefully constrain user-mappable
  execute-only memory that privileged code can read; treat such mappings as a
  PAN-bypass surface.
- **Layer with related primitives.** PAN pairs with
  [PXN](pxn-on-apple.md)-style no-execute-of-user-pages controls and with the
  broader Apple-silicon set (KIP, PAC, Fast Permission Restrictions) so a single
  boundary failure is not sufficient.

!!! warning "Known caveats"
    PAN constrains *data* access by user-reachability; it does not by itself stop
    every privileged read (notably execute-only mappings historically), and it
    offers no protection once an attacker already has reliable kernel
    read/write. It is one boundary among several, not a standalone defense.

## References

- Siguza. *PAN.* — <https://blog.siguza.net/PAN/>
- Apple. *Apple Platform Security* (operating-system integrity, Apple-silicon
  protections). — <https://support.apple.com/guide/security/operating-system-integrity-sec8b776536b/web>
- Linux kernel. *arm64: Add support for Privileged Access Never.* —
  <https://lwn.net/Articles/651614/>
