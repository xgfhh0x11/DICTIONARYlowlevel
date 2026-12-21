# Xen grant transfer IOMMU stale mapping (CVE-2019-17340)

> When grant-transfer code replaces a page whose machine address is too large for the guest interface, it mis-sets page accounting and leaves a stale IOMMU mapping, leaking memory and (with passthrough) risking cross-guest access.

## Mechanism

!!! note "Bug class / invariant"
    Grant *transfer* moves page ownership between domains. When the page's machine
    address cannot be represented in the guest interface (very large-memory hosts),
    Xen allocates a replacement page — but it **failed to set the new page's
    accounting properties correctly and did not update internal transfer state**.
    The invariant violated is twofold: **page reference/ownership accounting must
    stay consistent**, and **IOMMU mappings must be torn down when a page changes
    hands**. The result is a memory leak plus a *stale IOMMU mapping*: a passthrough
    guest's device may retain DMA access to a page it no longer owns — a
    use-after-(re)assignment style cross-guest exposure.

## Walkthrough

!!! warning "Conceptual only"
    High-level reconstruction from XSA-284.

1. On a large-memory host, a guest performs grant transfers involving pages with
   machine addresses beyond the guest interface limit.
2. Xen substitutes a replacement page but mis-accounts it and skips IOMMU cleanup.
3. The stale IOMMU entry lets a passed-through device keep DMA access, while the
   accounting error leaks memory; privilege escalation / cross-guest read cannot
   be ruled out.

## Detection

- Hosts with very large physical memory (>16 TiB / >168 GiB thresholds) running
  PCI passthrough guests doing grant transfers.
- Memory-accounting drift (leaks) over time; unexpected DMA to reassigned pages.

## Mitigation

- **Apply the XSA-284 patch** (Xen 4.7.x–unstable) which fixes page accounting and
  removes the stale IOMMU mapping on transfer.
- Mitigation: avoid PCI passthrough to untrusted guests; ARM is not affected.

## References

- [Xen Security Advisory XSA-284](https://xenbits.xen.org/xsa/advisory-284.html)
- [NVD: CVE-2019-17340](https://nvd.nist.gov/vuln/detail/CVE-2019-17340)
