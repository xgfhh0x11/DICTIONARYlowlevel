# Xen 2-level event channel 32-bit limit corruption (CVE-2020-25600)

> A 32-bit PV/HVM domain can allocate event channels beyond its supported 1023 limit, writing past the 2-level event-channel bitmaps into other fields of the shared-info structure.

## Mechanism

!!! note "Bug class / invariant"
    Xen's 2-level event-channel ABI stores pending/masked bitmaps in the
    guest-shared `shared_info` page. The usable channel count depends on word
    size: **1023 for 32-bit x86 domains** versus 4095 for 64-bit/ARM. The bug:
    the per-domain channel limit was recorded during domain initialization, *at a
    time when the domain was still treated as 64-bit*, before domain properties
    (32-bit-ness) were honored. The invariant violated is that **event-channel
    indices must stay within the bitmap region sized for the domain's actual word
    width**. Allocating channels in the 1024–4095 range on a 32-bit domain causes
    bit operations to land in adjacent `shared_info` fields — a controlled
    out-of-bounds write within the shared structure.

## Walkthrough

!!! warning "Conceptual only"
    High-level reconstruction from XSA-342.

1. A 32-bit domain (or a 32-bit domain serving others) requests allocation of
   event channels past index 1023.
2. Because the recorded limit reflected the 64-bit default, the request is not
   rejected.
3. Pending/mask bit updates for those high channels index past the 32-bit bitmap
   and corrupt neighbouring portions of the shared-info structure, leading to a
   system-wide DoS.

## Detection

- Domains allocating an anomalously high number of event channels, especially
  32-bit guests near/over the 1023 boundary.
- Hypervisor instability or Dom0 malfunction correlated with one 32-bit domain.
- Telemetry on `EVTCHNOP_*` hypercall volume per domain.

## Mitigation

- **Apply the XSA-342 patch** (Xen 4.4 through 4.14/unstable) which records the
  limit after domain word-size is established.
- Configuration mitigation: cap a 32-bit guest's event channels to 1023.
- Prefer FIFO event channels are not a fix here; the issue is the 2-level limit
  bookkeeping specifically.

## References

- [Xen Security Advisory XSA-342](https://xenbits.xen.org/xsa/advisory-342.html)
- [NVD: CVE-2020-25600](https://nvd.nist.gov/vuln/detail/CVE-2020-25600)
