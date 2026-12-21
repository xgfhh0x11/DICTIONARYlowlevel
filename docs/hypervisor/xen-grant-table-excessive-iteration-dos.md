# Xen grant table excessive iteration DoS (CVE-2021-28698)

> Grant-table maptrack accounting iterates over all entries — including never-used ones — letting a guest force long CPU-bound scans and cause a system-wide DoS.

## Mechanism

!!! note "Bug class / invariant"
    Xen tracks grant mappings in per-domain maptrack structures. Resource-usage
    bookkeeping walks the maptrack space, but the iteration covered **all entries,
    including unused/never-initialized ones**, rather than bounding work to the
    active set. The invariant violated is that **work performed on a guest's
    behalf must be proportional to its actual resource usage, not to the maximum
    possible table size**. A guest that inflates the maptrack space forces
    prolonged, non-productive iteration that starves the host CPU.

## Walkthrough

!!! warning "Conceptual only"
    High-level reconstruction from XSA-380.

1. A guest creates many grant mappings (growing the maptrack frames).
2. Operations that scan the maptrack now iterate across the inflated space,
   including unused slots.
3. Repeatedly triggering these scans monopolizes CPU and degrades the whole host.

## Detection

- Guests with anomalously high grant-mapping counts / maptrack frame growth.
- CPU starvation correlated with one domain's grant-table activity.

## Mitigation

- **Apply the XSA-380 patch** (Xen 4.11–4.15.x and unstable) which bounds the
  iteration to active entries.
- Configuration: limit `gnttab_max_maptrack_frames` (e.g. `=256`), or set
  `max_maptrack_frames=0` for non-driver domains that never map grants.

## References

- [Xen Security Advisory XSA-380](https://xenbits.xen.org/xsa/advisory-380.html)
- [NVD: CVE-2021-28698](https://nvd.nist.gov/vuln/detail/CVE-2021-28698)
