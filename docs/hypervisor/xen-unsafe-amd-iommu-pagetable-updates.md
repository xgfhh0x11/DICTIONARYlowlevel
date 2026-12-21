# Xen unsafe AMD IOMMU pagetable updates (CVE-2020-27670)

> XSA-347: AMD/Hygon IOMMU page-table and Device Table entries are mutated field-by-field while live, letting the IOMMU observe torn, partially-updated entries.

## Mechanism

!!! note "Bug class: non-atomic update of in-use hardware structures"
    An IOMMU page-table entry (and the Device Table entry that roots a device's
    translation) is the security boundary that confines a passed-through PCI
    device to the memory its owning guest is allowed to reach. The invariant a
    defender cares about is: **the IOMMU must never act on a half-written
    entry.** On AMD/Hygon hardware, an entry can span multiple 64-bit words
    (e.g. present bit, next-level pointer, permission/level fields). Xen updated
    these words "in a step by step manner, without regard to them being
    potentially in use by the IOMMU." Because the IOMMU walks tables
    concurrently with the CPU, a device DMA can be translated against a state
    that is neither the old nor the intended new entry — for example a stale
    next-level pointer combined with freshly-written permission bits. That torn
    read can resolve to a physical frame the guest should not be able to touch,
    breaking DMA confinement.

The exposure is limited to configurations that actually program the IOMMU on
behalf of a guest: guests granted **physical device pass-through**. VT-d (Intel)
and Arm SMMU code paths are not affected by this specific advisory.

## Walkthrough

!!! warning "Conceptual only"
    Based entirely on the public, patched XSA-347 advisory. No offsets,
    gadget chains, or weaponized code are reproduced here.

High-level logical steps the advisory describes:

1. A guest owns a pass-through device whose IOMMU mappings change at runtime
   (balloon, grant map/unmap, or remapping of guest physical pages).
2. Xen rewrites the corresponding AMD IOMMU PTE / Device Table entry one word
   at a time rather than publishing the new entry atomically (single 128-bit
   write or write-then-flush ordering).
3. The device's own DMA engine, walking tables in parallel, latches an entry
   that mixes old and new words.
4. The translation resolves to an unintended frame, yielding cross-domain
   **data corruption, data leak, DoS, or privilege escalation** depending on
   what the mismapped frame contains.

The fix publishes updates atomically / in a safe order and flushes before the
entry is considered live, so the hardware never observes a torn entry.

## Detection

- Inventory which guests have PCI/GPU/NVMe pass-through; only those are exposed.
  Treat any unpatched host with active pass-through as in-scope.
- Watch hypervisor logs for AMD IOMMU **I/O page faults** (IO_PAGE_FAULT) and
  event-log entries that correlate with map/unmap activity — torn entries tend
  to surface as faults for addresses the guest "should" own.
- Monitor for unexplained guest or host instability (crashes, memory
  corruption) on AMD/Hygon hosts running passthrough workloads.
- Use VM/host integrity baselines: silent data corruption is the hardest signal,
  so checksum-verifying long-lived guest memory regions can surface anomalies.

## Mitigation

- **Patch.** Apply the XSA-347 update (xsa347 series) for your Xen branch; this
  is the only complete fix. The patch makes IOMMU PTE / Device Table updates
  safe against concurrent in-flight use.
- **Reduce attack surface:** avoid raw PCI pass-through where it is not required;
  prefer paravirtual or mediated devices that do not expose a guest-controlled
  IOMMU mapping lifecycle.
- **Defense in depth:** keep IOMMU/ACS isolation enabled, and restrict
  pass-through to trusted guests only on unpatched hosts.

## References

- [Xen Security Advisory XSA-347 (CVE-2020-27670)](https://xenbits.xen.org/xsa/advisory-347.html)
- [NVD: CVE-2020-27670](https://nvd.nist.gov/vuln/detail/CVE-2020-27670)
