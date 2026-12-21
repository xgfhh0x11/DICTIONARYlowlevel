# Xen XSA-107 FIFO event-channel control-block mishandling DoS

> Xen XSA-107 / CVE-2014-6268: the hypervisor fails to verify a FIFO event-channel control block exists before binding/moving an event, so a guest can drive `evtchn_fifo_set_pending()` into a missing-control-block crash — a guest-to-host denial of service.

## Mechanism

!!! note
    Xen's FIFO event-channel ABI keeps a per-VCPU **control block** that must be
    initialized (via `EVTCHNOP_init_control`) before FIFO events are delivered to
    that VCPU. The isolation invariant is that the hypervisor checks the control
    block exists before using it. XSA-107 is a **missing-initialization check**:
    events can be bound while still in 2-level ABI mode (e.g. by the toolstack
    before domain start), so a control block may be absent. In
    `evtchn_fifo_set_pending()`, that leads to a crash when (a) the event targets
    a VCPU with no control block (queue lookup fails) or (b) VCPU 0 has no control
    block (default-queue access fails). A guest binding/moving a FIFO event to
    such a VCPU drives the hypervisor to crash — guest→host DoS.

Sibling FIFO event-channel bugs:
[XSA-188 use-after-free](xen-fifo-event-channel-use-after-free.md) (free-but-not-null)
and [XSA-359 reordered-read NULL deref](xen-xsa-359-fifo-event-channel-reordered-read-null-deref.md)
(memory ordering).

## Walkthrough

Public reference: Xen Security Advisory 107 and NVD CVE-2014-6268. Conceptual
path (illustrative; advisory states the class):

1. From the guest, bind or move a FIFO event channel to a VCPU whose per-VCPU
   control block has **not** been initialized (no successful `init_control` for
   that VCPU), or rely on VCPU 0 lacking a control block.
2. Trigger event delivery so `evtchn_fifo_set_pending()` runs with the missing
   control block; the queue/default-queue lookup dereferences absent state.
3. The hypervisor crashes (availability impact only — no info leak / code exec).

Expected observable: host crash traced to `evtchn_fifo_set_pending` following
FIFO event-channel use before per-VCPU control-block setup completes.

!!! warning
    Patched issue documented for the bug class. Conceptual only.

## Detection

- Guests binding/moving event channels to VCPUs that lack initialized FIFO
  control blocks; FIFO event-channel use before completing per-VCPU
  `init_control`.
- Host crashes traced to the `evtchn_fifo_set_pending` path.

## Mitigation

- Apply `xsa107-*.patch`. Affected: Xen **4.4 and later** (NVD lists 4.4.0,
  4.4.0-RC1, 4.4.1). Impact is DoS only (CVSS v2 4.9, availability-only).

## References

- Xen Security Advisory 107, "Mishandling of uninitialised FIFO-based event
  channel control blocks", <https://xenbits.xen.org/xsa/advisory-107.html>
- NVD, CVE-2014-6268, <https://nvd.nist.gov/vuln/detail/CVE-2014-6268>
