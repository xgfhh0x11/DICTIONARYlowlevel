# Xen IRET-in-multicall PV mode confusion (CVE-2017-8903)

> Placing the `IRET` hypercall mid-multicall makes later batch entries run as if in guest kernel mode, causing wrong pagetable selection and accounting errors that grant a 64-bit PV guest writable access to its own pagetables — and thus all of memory.

## Mechanism

!!! note "Bug class / invariant"
    A Xen *multicall* batches several hypercalls. The `IRET` hypercall changes the
    guest's current mode (user↔kernel). When `IRET` appears in the middle of a
    multicall batch, **subsequent entries in the same batch incorrectly assume
    guest kernel-mode context**, so Xen uses the wrong pagetables and mis-tracks
    page type/reference accounting. The invariant violated is that **the
    guest-mode context governing pagetable selection and type-refcounting must be
    consistent for every hypercall**. The confusion lets a 64-bit PV guest obtain
    writable access to some of its pagetables, which generalizes to reading and
    writing all of system memory — full host compromise.

## Walkthrough

!!! warning "Conceptual only"
    High-level reconstruction from XSA-213.

1. A 64-bit PV guest constructs a multicall containing an `IRET` followed by
   pagetable-related hypercalls.
2. After `IRET`, the batch's mode bookkeeping is wrong; later entries operate with
   kernel-mode assumptions and the wrong pagetable base.
3. The guest gains writable access to a pagetable, then escalates to arbitrary
   memory read/write and host privilege.

## Detection

- 64-bit PV guests issuing multicalls that embed `IRET` between other hypercalls.
- Hypervisor pagetable type/refcount validation failures tied to one PV domain.
  Related primitive: [page-table manipulation](../mitigation/page-table-manipulation.md).

## Mitigation

- **Apply the XSA-213 patch** (all 64-bit Xen on x86; per-branch 4.5–4.8 and
  unstable). 
- Mitigation: run only HVM or 32-bit PV guests (only 64-bit PV is affected), or
  restrict 64-bit PV to trusted administrators.

## References

- [Xen Security Advisory XSA-213](https://xenbits.xen.org/xsa/advisory-213.html)
- [NVD: CVE-2017-8903](https://nvd.nist.gov/vuln/detail/CVE-2017-8903)
