# Xen XSA-359 FIFO event-channel reordered-read NULL deref

> Xen XSA-359 / CVE-2020-29571: the FIFO event-channel consumer side lacks read-ordering protection, so on a weakly-ordered (ARM) CPU reordered reads of the control structure can pass a bounds check and dereference NULL — crashing the hypervisor.

## Mechanism

!!! note
    Most FIFO event-channel operation-time functions share a bounds check that
    relies on the CPU observing consistent control-structure state. The producer
    side uses appropriately ordered writes, but the **consumer side lacks the
    corresponding read ordering** ("isn't protected against re-ordered reads").
    The isolation invariant — that the consumer never acts on a half-published
    control structure — fails on a weakly-ordered CPU: reordered reads can let the
    consumer see stale/NULL state that still passes the bounds check, and then
    dereference a NULL pointer, crashing the hypervisor and the whole system.
    Per NVD, **only Arm systems may be vulnerable** (x86 is strongly-ordered
    enough to be safe).

Sibling FIFO event-channel bugs:
[XSA-188 use-after-free](xen-fifo-event-channel-use-after-free.md) and
[XSA-107 control-block mishandling DoS](xen-xsa-107-fifo-event-channel-control-block-mishandling-dos.md).

## Walkthrough

Public reference: Xen Security Advisory 359 and NVD CVE-2020-29571. Conceptual
path (illustrative; advisory states the class):

1. On an **ARM** host, a guest using FIFO event channels concurrently drives
   event-channel expansion/operations.
2. The consumer path reads the FIFO control-structure state while the producer's
   ordered writes have not yet become visible in order on the weakly-ordered CPU.
3. The stale/NULL view passes the bounds check and is dereferenced, crashing the
   host (availability impact only).

Expected observable: hypervisor crash on an ARM host correlated with guests
heavily exercising FIFO event-channel operations / channel expansion. The
transient ordering race is hard to observe before the crash.

!!! warning
    Patched issue documented for the bug class. Conceptual only.

## Detection

- Architecture-aware: relevant only on **ARM** hosts. Monitor for hypervisor
  crashes correlated with guests heavily exercising FIFO event-channel operations.

## Mitigation

- Apply `xsa359.patch` (adds the missing read ordering). Affected: Xen 4.4 and
  later (NVD: 4.4.0 through 4.14.0); 4.3 and earlier not vulnerable. **ARM only;
  x86 not vulnerable.** CVSS 3.1 6.2 (availability-only). No mitigation without
  the patch.

## References

- Xen Security Advisory 359, "FIFO event channels control structure ordering",
  <https://xenbits.xen.org/xsa/advisory-359.html>
- NVD, CVE-2020-29571, <https://nvd.nist.gov/vuln/detail/CVE-2020-29571>
