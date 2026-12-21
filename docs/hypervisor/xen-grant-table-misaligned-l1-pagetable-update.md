# Xen grant table misaligned L1 pagetable update (CVE-2017-12137)

> The grant-map path that accepts a guest L1 pagetable entry did not enforce alignment, so a misaligned update corrupts the target PTE and following entries with guest-controlled values — a PV-guest-to-host escalation.

## Mechanism

!!! note "Bug class / invariant"
    When a PV guest maps a grant, Xen accepts either a linear address or a direct
    L1 pagetable-entry (PTE) reference identifying where to install the mapping.
    The linear-address path truncates/aligns the value, but the **L1-entry path
    omitted alignment validation**. A PTE write that is not 8-byte aligned spills
    guest-controlled bits across the intended entry *and the adjacent one*, and if
    it crosses a page boundary it can corrupt arbitrary heap pages. The invariant
    violated is that **pagetable writes must be naturally aligned and confined to
    the single targeted entry**. With control over PTE contents, a PV guest gains
    a path to full host privilege.

## Walkthrough

!!! warning "Conceptual only"
    High-level reconstruction from XSA-227.

1. A PV guest issues a grant-map operation specifying the destination via an L1
   PTE reference with a deliberately misaligned offset.
2. Xen performs the update without re-aligning, corrupting the target PTE plus the
   next entry with attacker-controlled values.
3. The resulting mapping/pagetable corruption is leveraged into arbitrary
   host-memory access and privilege escalation.

## Detection

- PV guests submitting grant-map requests with misaligned L1-entry references.
- Hypervisor pagetable-validation failures or memory corruption tied to one PV
  domain. See also [page-table manipulation](../mitigation/page-table-manipulation.md).

## Mitigation

- **Apply the XSA-227 patch** (all x86 Xen versions) which enforces alignment on
  the L1-entry grant-map path.
- Mitigation: run only HVM guests with a dom0-hosted qemu (avoids the PV grant
  path and untrusted stub device models).

## References

- [Xen Security Advisory XSA-227](https://xenbits.xen.org/xsa/advisory-227.html)
- [NVD: CVE-2017-12137](https://nvd.nist.gov/vuln/detail/CVE-2017-12137)
