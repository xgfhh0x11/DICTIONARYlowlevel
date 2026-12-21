# VMCS shadowing

> An Intel VT-x feature that lets a guest hypervisor (L1) execute VMREAD/VMWRITE against a shadow VMCS directly in non-root mode without a VM-exit to L0, using VMREAD/VMWRITE bitmaps to choose which fields are accessed natively versus trapped — a major nested-virtualization speedup and a control surface that must be configured tightly.

## Mechanism

!!! note
    Without shadowing, every VMREAD/VMWRITE L1 issues against its vmcs12 causes a
    VM-exit so L0 can emulate it — expensive when L1 touches many fields per
    L2 entry/exit. With **VMCS shadowing**, L0 marks a VMCS as a *shadow VMCS*
    (via `VMCS link pointer` and the "VMCS shadowing" execution control) and lets
    L1's VMREAD/VMWRITE read/write that shadow directly in non-root operation. Two
    4 KB **VMREAD/VMWRITE bitmaps** (whose physical addresses sit in execution
    control fields) decide per-field whether access is native (no exit) or still
    traps to L0. The intent: the ~5-10% of fields accessed often go to the shadow
    directly; rarely-touched fields trap so L0 can keep its emulated state in sync.
    The invariant: L0 must keep the shadow VMCS and the real vmcs02 consistent and
    must trap any field whose native modification by L1 could break isolation.
    **Bug class:** a mis-programmed bitmap (letting L1 natively write a field L0
    assumed it controlled) or shadow/real desync is a nested-VMX correctness and
    potentially escape hazard.

Optimizes [VMCS multiplexing for nesting](vmcs-multiplexing-for-nesting.md); same
spirit as [enlightened VMCS](enlightened-vmcs-for-nested-hyper-v.md) for Hyper-V.

## Walkthrough

Conceptual L0 setup (from the Intel SDM and KVM shadow-VMCS support):

1. Allocate a shadow VMCS; set its `revision_id`, mark it shadow
   (`VMCS shadowing` bit in secondary execution controls; bit 31 of the shadow
   VMCS header / link pointer wiring).
2. Allocate `vmread_bitmap` and `vmwrite_bitmap` (4 KB each); clear bits for the
   hot fields (allow native access) and set bits for fields that must still exit.
3. Point the active vmcs02's `VMREAD_BITMAP`/`VMWRITE_BITMAP` address fields at
   them and set the `VMCS link pointer` to the shadow VMCS.
4. Now L1's VMREAD/VMWRITE on hot fields hit the shadow with no exit; cold fields
   trap to L0 for synchronized emulation.

Expected: large reduction in VMREAD/VMWRITE-induced exits while L0 still mediates
sensitive fields.

!!! warning
    Conceptual; shadow-VMCS programming is L0 (host) code. No exploit provided.

## Detection

- Hypervisor testing: verify the bitmaps trap every field whose native write by L1
  could weaken isolation; audit shadow/real consistency.

## Mitigation

- Default-deny in the bitmaps: only allow native access for fields proven safe.
- Keep shadow VMCS and vmcs02 synchronized on every nested entry/exit.
- Exercise with nested-virtualization fuzzing to catch desync bugs.

## References

- [William Lam: Intel VMCS Shadowing and nested virtualization (VMREAD/VMWRITE bitmaps)](https://williamlam.com/2013/06/will-intels-vmcs-shadowing-feature.html)
- [KVM Forum 2013: Nested virtualization — shadow turtles](https://www.linux-kvm.org/images/e/e9/Kvm-forum-2013-nested-virtualization-shadow-turtles.pdf)
