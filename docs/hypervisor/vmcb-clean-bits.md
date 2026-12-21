# VMCB clean bits (state caching control)

> The AMD-V VMCB "clean bits" (VMCB State Caching) field that tells the CPU which VMCB regions are unchanged since the last VMRUN so it may reuse cached state — a performance feature whose mishandling can leave the running guest using stale control state, a correctness/isolation footgun.

## Mechanism

!!! note
    VMCB State Caching lets the processor cache parts of the VMCB (interception
    vectors, TSC offset/pause-filter, IOMSRPM bitmap pointers, nested-paging
    state, segment registers, etc.) across VMRUNs. The **VMCB Clean Field** is a
    bitmask: each bit corresponds to a group of VMCB fields. If the host leaves a
    clean bit **set**, it asserts "I did not modify this group, you may use the
    cached copy"; clearing the bit forces the CPU to reload that group from the
    VMCB on the next VMRUN. The invariant: **whenever the host edits a VMCB group,
    it must clear the matching clean bit.** If it forgets, the CPU keeps running
    the guest with stale interception/paging/TSC state — the guest may, e.g.,
    execute an instruction the host *thought* it had re-enabled an intercept for,
    or run on a stale nested-paging root. **Bug class:** clean-bit desynchrony in a
    hypervisor (especially nested SVM, where L0 builds a merged VMCB02 from L1's
    VMCB12) is a recurring source of state-confusion bugs that can break the
    intended trap-and-emulate semantics.

Companion to [VMCB manipulation](vmcb-manipulation.md); conceptually analogous to
Intel's [enlightened VMCS](enlightened-vmcs-for-nested-hyper-v.md) clean-field
optimization for nested Hyper-V.

## Walkthrough

Illustrative clean-bit handling (conceptual, from the AMD SVM manual and SVM
implementations such as Xen's `vmcb.c`):

```c
/* host modifies the interception vectors, so it MUST clear that clean bit */
vmcb->control.intercept |= (1ULL << INTERCEPT_CPUID);
vmcb->control.clean &= ~CLEAN_INTERCEPTS;   /* force reload of intercepts */

/* host did NOT touch the I/O & MSR permission maps this time */
/* leaving CLEAN_IOPM set lets the CPU reuse the cached bitmap pointers   */

asm volatile("vmrun" :: "a"(vmcb_phys));
```

Expected (correct): the CPU reloads the intercept group, so the new CPUID intercept
takes effect. Expected (buggy): if `CLEAN_INTERCEPTS` were left set, the guest could
execute CPUID without trapping because the CPU used cached intercepts.

!!! warning
    Conceptual; clean-bit programming is host SVM (ring-0) code. No exploit chain
    provided.

## Detection

- Hypervisor testing: assert that any VMCB group written since the last VMRUN has
  its clean bit cleared (instrument the VMCB write paths).
- Differential testing / nested-SVM fuzzing surfaces clean-bit state confusion.

## Mitigation

- Centralize VMCB edits behind helpers that clear the corresponding clean bit
  automatically (as mature VMMs do).
- Conservatively clear all clean bits when in doubt (correctness over the caching
  speedup) — the field is purely an optimization.
- In nested SVM, recompute clean bits for VMCB02 rather than trusting VMCB12.

## References

- [AMD64 / Secure Virtual Machine Architecture Reference Manual — VMCB State Caching](https://www.0x04.net/doc/amd/33047.pdf)
- [NoirVisor SVM core readme — VMCB State Caching / clean bits](https://github.com/Zero-Tang/NoirVisor/blob/master/src/svm_core/readme.md)
