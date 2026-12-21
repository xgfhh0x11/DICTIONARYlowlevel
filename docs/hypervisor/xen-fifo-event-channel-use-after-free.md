# Xen FIFO event-channel use-after-free

> Xen XSA-188 / CVE-2016-7154: a use-after-free in the FIFO event-channel code where an error path frees a control structure without nulling the pointer, letting a later event-channel operation operate on freed hypervisor memory.

## Mechanism

!!! note
    Xen's FIFO event-channel ABI lets a guest register per-VCPU control
    structures via `EVTCHNOP_init_control` and grow event arrays via
    `EVTCHNOP_expand_array`. The isolation invariant is that hypervisor
    bookkeeping for these structures stays consistent across guest-driven
    operations. In XSA-188, the error path of `EVTCHNOP_init_control` — taken
    when the guest passes an **invalid guest frame number** — frees a control
    structure but does **not null the associated pointer**. A subsequent FIFO
    event-channel operation then dereferences/operates on that dangling pointer
    as if it were still valid: a use-after-free driven entirely by guest input,
    inside the hypervisor, crossing the guest→host boundary.

This is the classic "free-but-don't-null on the error path" UAF; compare the
related FIFO event-channel ordering/init bugs in
[XSA-107 control-block mishandling DoS](xen-xsa-107-fifo-event-channel-control-block-mishandling-dos.md)
and [XSA-359 reordered-read NULL deref](xen-xsa-359-fifo-event-channel-reordered-read-null-deref.md),
and the broader interface in [Xen PV hypercalls](xen-pv-hypercalls.md).

## Walkthrough

Public reference: Xen Security Advisory 188 and NVD CVE-2016-7154. Conceptual
reproduction path (illustrative — the advisory states the class, not a
weaponized chain):

1. From the guest, call `EVTCHNOP_init_control` with a deliberately **invalid
   guest frame number** to force the error path that frees the control structure
   while leaving the pointer set.
2. Issue a follow-up FIFO operation (`EVTCHNOP_expand_array`, or another
   `EVTCHNOP_init_control`) that reuses the now-stale pointer.
3. The hypervisor operates on freed memory; reclaiming that allocation with
   controlled content is the path toward corruption.

Expected observable: hypervisor instability / crash correlated with FIFO
event-channel operations from a guest.

!!! warning
    Patched issue documented for the bug class. Conceptual only — no reclaim
    object or layout detail.

## Detection

- Monitor guests invoking `EVTCHNOP_init_control` with invalid frame numbers,
  immediately followed by other FIFO event-channel operations.
- Hypervisor oopses/crashes traced to FIFO event-channel code paths; unexpected
  dom0/host instability tied to evtchn allocation.

## Mitigation

- Apply `xsa188.patch`, which nulls the freed pointer. Per the advisory **only
  Xen 4.4 is affected** (4.5+ and 4.3-and-earlier are not; NVD lists 4.4.0–4.4.4).
- Impact: a malicious guest administrator can crash the host (DoS); the advisory
  notes code execution / info leak "cannot be excluded." Restrict guest-admin
  trust accordingly.

## References

- Xen Security Advisory 188, "Use after free in FIFO event channel code",
  <https://xenbits.xen.org/xsa/advisory-188.html>
- NVD, CVE-2016-7154, <https://nvd.nist.gov/vuln/detail/CVE-2016-7154>
