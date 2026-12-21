# Xen XSA-148 PV pagetable fast-path validation guest-to-host

> Xen XSA-148 / CVE-2015-7835: a PV guest can bypass L2 pagetable-entry validation to create writeable superpage (large-page) mappings — even without `allowsuperpage` — defeating PV memory safety and giving full system control.

## Mechanism

!!! note
    Xen PV guests author their own page tables, but Xen validates each entry and
    keeps protected pages (e.g. pagetable pages) read-only. The isolation
    invariant is that a PV guest can never create a writeable mapping that
    overlaps memory Xen needs to keep read-only. XSA-148 is a **PTE-validation
    bypass**: L2 page-table-entry validation (in `mod_l2_entry`) can be
    circumvented, letting a PV guest create **writeable superpage (2 MB)
    mappings**. A writeable large page overlapping read-only/protected memory
    breaks the invariant — the guest gains write access to memory it should not
    control and thus full control of the system. Notably this works **even when
    the `allowsuperpage` option is not used**.

This is the superpage half of the Ouroboros pagetable bugs; see
[Xen Ouroboros hypercall vulnerabilities](xen-ouroboros-hypercall-vulnerabilities.md)
and the sibling self-reference bug
[XSA-182 PV pagetable / Qubes escape](xen-xsa-182-pv-pagetable-qubes-escape.md).

## Walkthrough

Public reference: Xen Security Advisory 148 and NVD CVE-2015-7835. Conceptual
path (illustrative; advisory states the class):

1. As a PV guest administrator, craft an L2 page-table entry that creates a
   superpage (PSE) mapping with the write bit set.
2. Drive the update so it slips past `mod_l2_entry` validation (the fast-path
   treats the change as safe; see the Ouroboros note for the `PSE`+`W` mechanic).
3. The resulting writeable large-page mapping overlaps memory that should be
   read-only — e.g. a pagetable page — giving the guest write control over it.
4. Editing those page tables yields arbitrary machine-frame read/write and host
   compromise.

Expected observable: hypervisor MM warnings/violations around `mod_l2_entry`, or
PV guests attempting superpage L2 mappings with `allowsuperpage` disabled.

!!! warning
    Historical, patched issue documented for the bug class. Conceptual only — no
    exploit offsets or layout.

## Detection

- PV guests attempting superpage L2 mappings, especially with `allowsuperpage`
  disabled.
- Integrity monitoring of pages expected to remain read-only under PV; hypervisor
  MM violations near `mod_l2_entry`.

## Mitigation

- Apply `xsa148*.patch` (fixes L2 PTE validation). Affected: Xen **3.4 and later**
  (NVD: 3.4 through 4.6.x); **PV guests only (32- and 64-bit); HVM unaffected;
  x86 only**. Requires guest-administrator privilege (CVSS v2 7.2, full
  compromise). Prefer HVM/PVH for untrusted guests.

## References

- Xen Security Advisory 148, "x86: Uncontrolled creation of large page mappings by
  PV guests", <https://xenbits.xen.org/xsa/advisory-148.html>
- NVD, CVE-2015-7835, <https://nvd.nist.gov/vuln/detail/CVE-2015-7835>
