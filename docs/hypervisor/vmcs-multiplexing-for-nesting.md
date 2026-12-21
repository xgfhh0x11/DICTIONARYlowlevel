# VMCS multiplexing for nesting (VMCS01/02/12)

> The nested-VMX technique where the bare-metal hypervisor (L0) merges the VMCS it uses for the guest hypervisor (VMCS01) with the VMCS the guest hypervisor built for its own guest (VMCS12) into a real hardware VMCS (VMCS02) used to actually run L2 — the core trick that makes recursive virtualization work, and a dense trust boundary.

## Mechanism

!!! note
    x86 has no hardware support for running a VMCS inside a VMCS. KVM's nested-VMX
    emulation bridges this with three structures (per the kernel nested-VMX doc):
    **vmcs01** is the VMCS L0 built to run L1; **vmcs12** is the VMCS L1 built to
    run L2 (L1 thinks this is loaded in hardware, but it is software-only and
    opaque except for `revision_id`/`abort`); **vmcs02** is the real VMCS L0 builds
    to run L2 on the metal. When L1 executes VMLAUNCH/VMRESUME, L0 traps it and
    **merges vmcs01 and vmcs12 into vmcs02** (host fields from vmcs01 so exits
    return to L0; guest fields and many controls from vmcs12). On an L2 VM-exit,
    L0 syncs results back into vmcs12 and either handles the exit itself or
    reflects it to L1. The isolation invariant is that **every control L0 copies
    from the guest-authored vmcs12 must be sanitized** so L1 cannot, via crafted
    vmcs12 fields, make L2 escape into L0 or make L0 mis-handle an exit. **Bug
    class:** nested-VMX field-merge bugs (wrong host-state, mis-merged exit
    controls, MSR-bitmap confusion) are a recurring guest-hypervisor → host
    escape/DoS surface.

Relies on [VMCS manipulation](vmcs-manipulation.md); accelerated by
[VMCS shadowing](vmcs-shadowing.md); underpins
[L2-to-L1 escape](l2-to-l1-escape.md) research.

## Walkthrough

Conceptual flow (from the Linux KVM nested-VMX documentation and Turtles project):

1. L1 sets up `vmcs12` in its memory and issues `VMPTRLD`/`VMWRITE` (trapped or
   shadowed) then `VMLAUNCH`.
2. L0 intercepts VMLAUNCH, reads `vmcs12`, and constructs `vmcs02`:
   - HOST_RIP/HOST_RSP/HOST_CR3 ← L0's own (so exits go to L0), **not** L1's.
   - Guest state and most execution controls ← `vmcs12` (after validation).
   - EPT: L0 builds a shadow/merged EPT (see [nested EPT](nested-ept.md)).
3. L0 `VMRESUME`s into L2 using `vmcs02`.
4. On L2 exit, L0 copies exit reason/qualification back into `vmcs12`, then either
   emulates or injects the exit to L1.

Expected: L1 observes standard VMX semantics for L2 while L0 retains real control.

!!! warning
    Conceptual description of a hypervisor-internal mechanism. No exploit recipe.

## Detection

- Hypervisor testing: validate that vmcs02 host-state always points at L0 and that
  no unsanitized vmcs12 control reaches hardware.
- Nested-virtualization fuzzing (harness VMs) exercises the merge logic.

## Mitigation

- Treat every vmcs12 field as untrusted input; whitelist/clamp controls before
  merging into vmcs02.
- Keep host-state fields authoritative in L0; never source them from vmcs12.
- Fuzz the nested-VMX entry/exit paths
  ([nested-virtualization fuzzing](nested-virtualization-fuzzing-via-harness-vms.md)).

## References

- [Linux Kernel: Nested VMX documentation (vmcs01/02/12)](https://docs.kernel.org/virt/kvm/x86/nested-vmx.html)
- [KVM Forum: Nested Virtualization (Turtles) overview](https://www.linux-kvm.org/images/3/33/02x03-NestedVirtualization.pdf)
