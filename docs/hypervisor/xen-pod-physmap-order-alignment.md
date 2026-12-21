# Xen PoD physmap order alignment (CVE-2021-28704)

> Xen XSA-388 / CVE-2021-28704 (with CVE-2021-28707/28708): populate-on-demand hypercall handlers fail to require the base page-frame number to be aligned for the requested page order, letting a malicious HVM/PVH guest crash the host (DoS; privesc/info-leak not excluded).

## Mechanism

!!! note
    Populate-on-demand (PoD) lets a guest be configured with more memory
    (`maxmem`) than is actually backed (`memory`), populating pages on first
    access. Hypercalls such as `XENMEM_decrease_reservation` and
    `XENMEM_populate_physmap` accept a page *order* (superpage size). The
    invariant is that the base GFN passed with an order must be aligned to that
    order. XSA-388 is a **missing alignment check**: the PoD implementations of
    these hypercalls don't enforce base-GFN alignment for the specified order, so
    a guest can drive misaligned superpage operations into inconsistent p2m
    state and crash the host.

The boundary crossed is the consistency of the p2m / PoD accounting that backs
guest memory.

## Walkthrough

Public reference: Xen Security Advisory 388 and NVD CVE-2021-28704. Conceptual
path (advisory states the class):

1. Configure (or run within) an HVM/PVH guest with PoD active (`maxmem` >
   `memory`).
2. Invoke `XENMEM_populate_physmap` / `XENMEM_decrease_reservation` with a page
   order and a base GFN that is *not* aligned to that order.
3. Xen processes the misaligned superpage request, corrupting p2m/PoD state and
   crashing the host.

!!! warning
    Historical, patched issue documented for the bug class. Conceptual only.

## Detection

- Host crashes correlated with HVM/PVH guests issuing physmap/reservation
  hypercalls; PoD-related assertion failures in hypervisor logs.
- Inventory which guests run with `maxmem` larger than `memory` (PoD active).

## Mitigation

- Apply XSA-388 patches (`xsa388-1.patch`, `xsa388-2.patch` and per-branch
  variants) for all Xen 4.7+.
- Workaround: disable PoD by ensuring guest config does not set `maxmem` larger
  than `memory`.
- Affected: all Xen 4.7+, x86 HVM/PVH guests (4.6 and earlier unaffected).

## References

- Xen Security Advisory 388, "PoD operations on misaligned GFNs",
  <https://xenbits.xen.org/xsa/advisory-388.html>
- NVD, CVE-2021-28704, <https://nvd.nist.gov/vuln/detail/CVE-2021-28704>
