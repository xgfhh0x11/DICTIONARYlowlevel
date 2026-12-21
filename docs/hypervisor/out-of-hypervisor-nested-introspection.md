# Out-of-Hypervisor (OoH) nested introspection

> Exposing hardware virtualization features that normally only a hypervisor uses (e.g. Intel Page Modification Logging) *up into the guest OS* via nested-virtualization plumbing, so the guest's own processes — or an introspection layer outside the guest hypervisor — can use them without running a full nested VM.

## Mechanism

!!! note
    Classic nested virtualization exposes the *whole* virtual hardware so a guest can
    run a hypervisor. **Out-of-Hypervisor (OoH)** inverts the granularity: rather than
    emulating a complete second VMX layer, OoH **individually exposes one
    hypervisor-oriented feature** to the guest OS so its processes can benefit from
    it. The motivating example is Intel **PML (Page Modification Logging)**, which a
    hypervisor uses for efficient dirty-page tracking (live migration). OoH makes PML
    usable by the guest OS itself.

    Two designs are proposed: **Shadow PML (SPML)** and **Extended PML (EPML)**. The
    plumbing reuses nested-virt translation (the L0 hypervisor mediating an L1's
    access to a feature) but stops short of full nesting — only the targeted feature's
    control/log structures are virtualized and surfaced. For introspection this is
    powerful: a monitor "out of" the guest hypervisor can obtain feature-level
    observation primitives (dirty-page logs, etc.) about a guest without a full nested
    hypervisor stack. The invariant the host still owns: it virtualizes the feature's
    control structures and must validate guest-supplied parameters, exactly as in
    [nested EPT](nested-ept.md) shadowing.

## Walkthrough

Public reference: Bitchebe & Tchana, "Out of Hypervisor (OoH): When Nested
Virtualization Becomes Practical" (arXiv 2202.13483). Conceptual flow (PML example):

1. L0 exposes the PML feature to L1/guest via OoH rather than full nesting.
2. **SPML:** L0 shadows the guest's PML log/buffer, populating it from its own
   dirty-tracking so the guest OS reads dirty-page records as if it owned PML.
3. **EPML:** the design extends PML so guest-level dirty logging is produced more
   directly, reducing overhead versus shadowing.
4. The guest OS (or an OoH-based introspection tool) consumes the dirty-page log to
   drive its own optimizations/monitoring — without booting a nested VM.

Expected observable: guest-usable dirty-page tracking (PML-style) with lower overhead
than emulating a complete nested hypervisor.

!!! warning
    Exposing virtualization features upward widens the host's validation surface: the
    feature's control structures are now guest-influenced and must be checked, or the
    feature becomes a new path into L0.

## Detection

- L0-side: OoH feature exposure and shadow-structure maintenance are host-visible;
  malformed guest feature-control parameters are the anomaly to watch.

## Mitigation

- Validate all guest-supplied feature control/log parameters at L0.
- Expose only the specific feature required (least privilege) rather than full
  nesting, and only to trusted guests.

## References

- S. Bitchebe, A. Tchana — "Out of Hypervisor (OoH): When Nested Virtualization
  Becomes Practical." https://arxiv.org/abs/2202.13483
