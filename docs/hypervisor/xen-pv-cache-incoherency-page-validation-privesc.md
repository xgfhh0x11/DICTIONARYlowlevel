# Xen PV cache-incoherency page validation privesc (CVE-2022-26363)

> Xen XSA-402 / CVE-2022-26363 (with CVE-2022-26364): with a device passed through, CPU cache contents can diverge from RAM so Xen's page-type validation wrongly concludes a page is safe — a malicious x86 PV guest administrator escalates to full host control.

## Mechanism

!!! note
    Xen maintains per-page **type reference counts** so a PV guest cannot directly
    write a page Xen treats as a pagetable: a page is validated as a pagetable
    only when its contents are known-safe. The invariant assumes the bytes Xen
    inspects in memory are the bytes the CPU will use. With **PCI passthrough**,
    cache-incoherent DMA / non-SelfSnoop behaviour can make cache contents diverge
    from main memory. XSA-402 is a **cache-incoherency validation bug**: Xen reads
    a page through one coherency view, concludes it is safe, while a different
    (stale/cached) view is actually used — so the guest can present "safe" content
    for validation yet have malicious content take effect, defeating the type
    system and yielding writeable pagetable access.

The boundary crossed is the integrity of PV pagetable type validation under cache
incoherency.

## Walkthrough

Public reference: Xen Security Advisory 402 and NVD CVE-2022-26363. Conceptual
path (advisory states the class):

1. As a PV guest with a passed-through device, set up memory where the cached and
   in-RAM views of a page differ.
2. Submit the page for type validation; Xen inspects the "safe" view and grants
   the pagetable type.
3. The effective (incoherent) contents differ, letting the guest write pagetable
   entries and escalate to full host control.

!!! warning
    Historical, patched issue documented for the bug class. Conceptual only.
    XSA-402 patches depend on XSA-401 being applied first.

## Detection

- Inventory PV guests with PCI passthrough on CPUs lacking SelfSnoop (pre-Ivy
  Bridge Intel) — the at-risk configuration.
- Integrity monitoring of pages that should remain read-only under PV; anomalous
  pagetable type transitions.

## Mitigation

- Apply XSA-402 patches (Xen 4.13–4.16 and unstable) **after** XSA-401.
- Workaround: do not pass devices through to untrusted PV guests.
- CPUs with SelfSnoop (Intel Ivy Bridge and later) are generally not affected.
  Prefer HVM/PVH for untrusted tenants.

## References

- Xen Security Advisory 402, "x86: P2M pool freeing / multiple cache-coherency
  pagetable issues", <https://xenbits.xen.org/xsa/advisory-402.html>
- NVD, CVE-2022-26363, <https://nvd.nist.gov/vuln/detail/CVE-2022-26363>
