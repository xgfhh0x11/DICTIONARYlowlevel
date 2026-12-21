# Xen superpage coalesce race write-to-freed (CVE-2020-27672)

> Xen XSA-345 / CVE-2020-27672: to coalesce 2MiB/1GiB superpages without holding locks continuously, Xen's mapping code can write to a page that has already been freed (and possibly reused) — a malicious guest crashes the host (DoS; data corruption / privesc not ruled out).

## Mechanism

!!! note
    For TLB efficiency Xen coalesces small mappings into 2MiB/1GiB superpages in
    `map_pages_to_xen()` / `modify_xen_mappings()`. To avoid lock contention
    during the coalescing checks, the code releases locks rather than holding them
    across the whole operation. The invariant is that a page being updated must
    still be live and owned by the operation. XSA-345 is a **drop-lock race
    (write-to-freed)**: between releasing and re-checking, the page table page can
    be freed (and potentially reused) while the code still writes to it. Writing
    to freed/reused memory corrupts hypervisor state.

The boundary crossed is memory-safety of hypervisor pagetable updates under a
lock-dropping optimisation.

## Walkthrough

Public reference: Xen Security Advisory 345 and NVD CVE-2020-27672. Conceptual
path (advisory states the class):

1. With device passthrough configured (shadow mode on VT-x for HVM/PVH), drive
   mapping operations that trigger superpage coalescing.
2. Race the lock-dropping window so the page-table page is freed/reused before
   the deferred write.
3. The stale write lands in freed/reused memory, corrupting hypervisor state and
   crashing the host.

!!! warning
    Historical, patched issue documented for the bug class. Conceptual only.

## Detection

- Host crashes / memory-corruption panics on hosts with device passthrough,
  correlated with mapping churn that exercises superpage coalescing.
- Hard to observe directly (timing race); primarily addressed by patching.

## Mitigation

- Apply XSA-345 patches (three per version, `xsa345/` … `xsa345-4.14/`) which fix
  locking in `map_pages_to_xen()` / `modify_xen_mappings()`.
- Workaround: run all guests in HVM/PVH with HAP enabled.
- Affected: Xen 3.2+, x86 only; requires device passthrough; HVM/PVH only
  vulnerable in shadow mode on VT-x-capable CPUs (Intel/Centaur/Shanghai).

## References

- Xen Security Advisory 345, "x86: undue deferral of IOMMU TLB flushes / write to
  freed page during superpage coalescing",
  <https://xenbits.xen.org/xsa/advisory-345.html>
- NVD, CVE-2020-27672, <https://nvd.nist.gov/vuln/detail/CVE-2020-27672>
