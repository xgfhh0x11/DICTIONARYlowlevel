# KVM nested EPT/NPT TLB-flush state confusion (Hyper-V hypercall)

> A nested-MMU logic bug (CVE-2026-46131) where KVM's Hyper-V "slow" TLB-flush hypercall path tests for generic nested-guest mode instead of the narrower nested-EPT/NPT MMU state, so a paravirtual flush can skip invalidating the second-level translation and leave stale guest-physical mappings live.

## Mechanism

!!! note
    Under nested virtualization with [nested EPT](nested-ept.md) (Intel) or nested
    NPT (AMD), address translation is two-level: a guest-virtual address resolves
    through L1's guest page tables and then through the **second-level** translation
    (EPT12/NPT) that L1 defines for L2, which L0 in turn shadows. When the guest OS
    requests a TLB flush via the **Hyper-V PV TLB-flush hypercall**, KVM must
    invalidate the correct translation caches — and which caches must be flushed
    depends on whether a *nested EPT/NPT MMU* is currently active, not merely on
    whether the vCPU is "in guest mode."

    CVE-2026-46131 is a state-confusion bug: the slow Hyper-V flush hypercall
    handler keyed its behaviour on general nested-guest mode rather than checking
    specifically for nEPT/nNPT. The fix narrows the condition ("check for
    nEPT/nNPT in slow flush hypercalls"). The broken invariant is **translation
    coherence across the isolation boundary**: a flush that should drop stale
    second-level mappings can be mis-scoped, so an L2 guest can continue to use
    *stale memory translations* — reading or writing guest-physical pages that
    should no longer be mapped, i.e. a confidentiality/integrity break.

## Walkthrough

Based on the public, patched advisory (kernel.org / MSRC; commit titled
"KVM: x86: check for nEPT/nNPT in slow flush hypercalls"). Conceptual path:

1. Host runs KVM with nested virtualization; an L1 guest uses Hyper-V
   enlightenments (see [enlightened VMCS](enlightened-vmcs-for-nested-hyper-v.md))
   and the PV TLB-flush hypercall, with nested EPT/NPT active for its L2 guest.
2. A translation that should be invalidated (e.g. after L1 remaps an L2 GPA)
   triggers the Hyper-V slow TLB-flush hypercall.
3. Because the handler checks generic nested mode rather than nEPT/nNPT state, the
   second-level (EPT/NPT) translation is not flushed as required.
4. L2 continues to access the stale mapping — the page the flush was supposed to
   unmap remains reachable.

!!! warning
    This is a *logic* bug, not a memory-corruption overflow; the exploit value is
    stale-translation access, which is timing/scheduling dependent. Keep any
    reproduction conceptual — exact triggering depends on KVM version and Hyper-V
    enlightenment negotiation.

## Detection

- Audit the kernel's Hyper-V TLB-flush hypercall handler: the corrected code
  predicates the slow-flush on nEPT/nNPT MMU state, not on `is_guest_mode()` alone.
- Behavioural symptom: an L2 observing memory contents that should have been
  unmapped after an L1-initiated remap + PV flush.
- Confirm the running kernel includes the CVE-2026-46131 fix.

## Mitigation

- Apply the patched kernel (CVE-2026-46131): correctly scope the flush to the
  nested-EPT/NPT MMU.
- Where patching lags, disabling nested virtualization removes the nEPT/nNPT path
  that the bug depends on.
- Restrict nested virtualization and Hyper-V enlightenments to trusted guests.

## References

- "CVE-2026-46131: Fixing Linux KVM Nested EPT/NPT Hyper-V TLB Flush State Bug."
  https://windowsnews.ai/article/cve-2026-46131-fixing-linux-kvm-nested-eptnpt-hyper-v-tlb-flush-state-bug.420643
- MSRC Security Update Guide — CVE-2026-46131 ("KVM: x86: check for nEPT/nNPT in
  slow flush hypercalls"). https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-46131
