# Xen #DB movss-shadow syscall privesc (CVE-2018-8897)

> A delayed `#DB` debug exception that arrives after the privilege transition of a PV `syscall` lets a PV guest run code with hypervisor stack/state, escalating to host privilege.

## Mechanism

!!! note "Bug class / invariant"
    On x86, executing `MOV SS` or `POP SS` sets a one-instruction "MOV SS shadow"
    that **suppresses interrupts and delays a pending `#DB`** until *after* the
    following instruction retires. If that next instruction is a control transfer
    into supervisor context, the hardware-level debug exception (e.g. armed via a
    data breakpoint) is delivered *after* the CPL/stack transition rather than
    before it. Xen's PV `syscall` path inherited this x86 architectural pitfall:
    the `#DB` could be taken while the CPU was already operating on hypervisor
    state but before Xen had safely re-established its own context, breaking the
    guest/hypervisor boundary. The security invariant violated is that **a
    guest-controlled debug exception must never execute with hypervisor stack or
    privilege**.

This is the same architectural ambiguity that affected many OS kernels in 2018;
in Xen it manifests against the PV `syscall`/exception entry path on x86.

## Walkthrough

!!! warning "Conceptual only"
    The following is a high-level reconstruction from the public XSA-260 advisory.
    No offsets, gadgets, or working exploit are given.

1. A 64-bit PV guest arms a hardware debug breakpoint (DR registers) so that a
   `#DB` will fire on a chosen entry point.
2. The guest issues a `MOV SS`/`POP SS` immediately before a `syscall` so the
   debug exception is shadowed and deferred across the privilege transition.
3. The deferred `#DB` is taken at a point where the processor has begun handling
   the transition in supervisor mode but Xen has not yet fully switched to its
   safe context.
4. Mishandling of that exception in the unexpected state can be steered toward
   privilege escalation to the hypervisor.

## Detection

- Monitor PV guests making unusual use of hardware debug registers (frequent
  DR7/DR0-3 reprogramming) — legitimate guest workloads rarely do this at high rate.
- Hypervisor crash/`#DB`-related panic logs or unexpected `#DB` from PV entry paths.
- EDR/host telemetry: anomalous `syscall` entry faults, unexpected domain crashes
  correlated with one tenant.

## Mitigation

- **Apply the XSA-260 patch** (Xen 4.6–4.10 and unstable received fixes); the entry
  path was corrected to handle the shadowed/deferred `#DB` safely.
- Run only **HVM or PVH** guests instead of PV guests (PV is the only attack surface).
- General defense in depth: keep CPU microcode and hypervisor current; restrict
  untrusted tenants from PV mode.

## References

- [Xen Security Advisory XSA-260](https://xenbits.xen.org/xsa/advisory-260.html)
- [NVD: CVE-2018-8897](https://nvd.nist.gov/vuln/detail/CVE-2018-8897)
