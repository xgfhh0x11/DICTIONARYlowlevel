# Xen IOMMU coalesced TLB flush use-after-free (CVE-2020-27671)

> Xen coalesced IOMMU TLB flushes also for page *removals*, dropping the page's last reference before the deferred flush completed — leaving a window where in-flight DMA reads/writes a freed/reassigned page.

## Mechanism

!!! note "Bug class / invariant"
    Xen batches per-page IOMMU TLB flushes into one operation for performance.
    This is safe for additions but was incorrectly applied to **page removals**:
    the page's final reference was released *before* the deferred IOMMU flush
    actually executed. The invariant violated is that **a page's IOMMU mapping
    must be flushed before the page can be freed or reassigned**. During the gap,
    a device's stale IOMMU translation still points at the page, so in-flight DMA
    from the original owner can read/write memory that has been freed and possibly
    handed to another domain — a use-after-free with cross-guest reach.

## Walkthrough

!!! warning "Conceptual only"
    High-level reconstruction from XSA-346.

1. An HVM/PVH guest with device passthrough (and non-shared IOMMU/CPU pagetables)
   removes IOMMU mappings such that the page refcount drops to zero.
2. The IOMMU flush is deferred (coalesced) while the page is already freed.
3. DMA using the stale translation hits freed/reassigned memory — data corruption,
   leaks, and potentially privilege escalation.

## Detection

- Passthrough guests with heavy IOMMU map/unmap churn on AMD hosts or Intel VT-d
  with non-shared pagetables / shadow mode.
- Memory corruption or cross-domain anomalies tied to DMA activity. See related
  [IOMMU bypass via device hotplug](../arch/iommu-bypass-via-device-hotplug.md).

## Mitigation

- **Apply the XSA-346 patch set** (Xen 4.10–4.14+; two patches) which flushes
  before releasing the reference on removals.
- Mitigation: avoid passthrough to untrusted guests; share IOMMU/CPU pagetables
  where supported. Xen ≤4.1 unaffected; ARM unaffected.

## References

- [Xen Security Advisory XSA-346](https://xenbits.xen.org/xsa/advisory-346.html)
- [NVD: CVE-2020-27671](https://nvd.nist.gov/vuln/detail/CVE-2020-27671)
