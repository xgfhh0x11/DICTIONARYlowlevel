# Nested EPT (shadow EPT in L0)

> Virtualizing Intel EPT for a guest hypervisor: L0 takes L1's guest-defined EPT (EPT12) and composes it with its own EPT (EPT01) into a single hardware "shadow" EPT (EPT02) that the CPU actually uses to run L2 — collapsing two levels of second-level translation into one.

## Mechanism

!!! note
    With [nested virtualization](nested-virtualization.md), L1 is a hypervisor that
    sets up EPT for *its* guest L2 (call it **EPT12**, mapping L2-physical to
    L1-physical). But L1 itself is a guest of L0, so L1-physical is not real physical
    — it goes through L0's EPT (**EPT01**, L1-physical to host-physical). Hardware
    only consults *one* EPT pointer when running a VM, so L0 must produce a single
    table, **EPT02 (the shadow EPT)**, that maps L2-physical straight to
    host-physical by **composing EPT12 ∘ EPT01**.

    L0 builds EPT02 lazily: when L2 faults on a translation, L0 walks EPT12 (which it
    reads from L1's memory) to get the L1-physical address, then walks EPT01 to reach
    host-physical, and installs the merged entry in EPT02. The invariant L0 must
    preserve is that L2 can never gain access EPT12 ∘ EPT01 would not grant — every
    merged permission is the *intersection* of both levels. L0 also has to keep EPT02
    coherent: if L1 edits EPT12 or invalidates translations (e.g. via INVEPT
    emulation or a PV TLB flush), L0 must invalidate the corresponding shadow entries
    — exactly the coherence requirement mishandled in
    [nested EPT/NPT TLB-flush state confusion](kvm-nested-ept-npt-tlb-flush-state-confusion.md).

## Walkthrough

Public reference: KVM "Nested VMX" documentation. Conceptual L0 flow:

1. L1 runs `VMRESUME`/`VMLAUNCH` for L2; its VMCS12 carries an `ept_pointer`
   referencing L1's EPT12.
2. L0 emulates entry: it sets up EPT02 and points the real VMCS02 EPTP at it, then
   runs L2 with hardware EPT enabled.
3. On an EPT02 miss (EPT violation), L0:
   - walks EPT12 (read from L1 memory) for L2-physical -> L1-physical,
   - walks EPT01 for L1-physical -> host-physical,
   - installs the intersected-permission entry into EPT02.
4. On L1 INVEPT / TLB-flush hypercall emulation, L0 drops the affected EPT02 entries
   so stale translations cannot persist.

Expected observable: L2 runs with hardware second-level paging (no per-access exit),
while L0 transparently merges the two translation layers.

!!! warning
    The shadow merge must intersect permissions and stay coherent on every L1 EPT or
    TLB change. A missed invalidation leaves L2 using a stale GPA mapping (a
    confidentiality/integrity bug); an over-permissive merge breaks isolation.

## Detection

- L0-side: instrument EPT02 (re)builds and INVEPT emulation; coherence bugs show up
  as L2 accessing memory after an L1-side unmap.
- Audit that merged entries take the minimum of EPT12 and EPT01 permissions.

## Mitigation

- Correctly invalidate shadow EPT on all L1 EPT edits and TLB-flush/INVEPT events
  (apply CVE-2026-46131-class fixes).
- Always intersect permissions across the two levels; never trust L1-supplied EPT
  entries without re-deriving host-physical mappings via EPT01.

## References

- "Nested VMX" — KVM x86 documentation (VMCS12/VMCS02, nested EPT).
  https://docs.kernel.org/virt/kvm/x86/nested-vmx.html
- "The Turtles Project: Design and Implementation of Nested Virtualization" (OSDI
  2010). https://www.cs.utexas.edu/~witchel/380L/papers/benyehuda10osdi-turtles.pdf
