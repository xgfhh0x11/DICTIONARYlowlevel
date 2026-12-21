# Xen INVPCID non-canonical address host crash (CVE-2018-19965)

> A guest-reachable TLB-flush path passed a non-canonical address to `INVPCID`, which raises `#GP(0)`, crashing the host — a regression introduced by PCID-based Meltdown mitigations.

## Mechanism

!!! note "Bug class / invariant"
    The `INVPCID` instruction faults with `#GP(0)` when asked to invalidate a
    **non-canonical** linear address. When Xen adopted PCID to reduce the
    performance cost of the Meltdown (KPTI-style) mitigations, a TLB-flushing code
    path began passing guest-influenced addresses to `INVPCID` **without ensuring
    canonical form**. The invariant violated is that **addresses handed to
    `INVPCID` in hypervisor context must be canonical**. A 64-bit PV guest can
    drive a non-canonical address into that path and trigger an unhandled `#GP`,
    crashing the host.

## Walkthrough

!!! warning "Conceptual only"
    High-level reconstruction from XSA-279.

1. A 64-bit PV guest performs operations that lead Xen's TLB-flush logic to issue
   `INVPCID` for a guest-controlled, non-canonical address.
2. `INVPCID` raises `#GP(0)` in hypervisor context.
3. The unexpected fault crashes the host (DoS).

## Detection

- 64-bit PV guests on Intel Haswell+ provoking hypervisor `#GP` faults.
- Host panic logs around TLB-flush / `INVPCID`.

## Mitigation

- **Apply the XSA-279 patch** (Xen 4.6–4.11.x) which canonicalizes/guards the
  address before `INVPCID`.
- Workaround: boot with `pcid=0` or `invpcid=0`.
- Mitigation by surface: only 64-bit PV guests are affected; HVM/PVH/32-bit PV are not.

## References

- [Xen Security Advisory XSA-279](https://xenbits.xen.org/xsa/advisory-279.html)
- [NVD: CVE-2018-19965](https://nvd.nist.gov/vuln/detail/CVE-2018-19965)
