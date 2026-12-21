# Xen PV early TLB flush type-ref race privesc (CVE-2022-26362)

> Xen XSA-401 / CVE-2022-26362: in `_get_page_type()` a TLB flush is issued too early, opening a race window where an x86 PV guest can re-establish a writeable mapping before writeability is prohibited — escalating to full host control.

## Mechanism

!!! note
    Xen enforces PV pagetable safety with per-page **type reference counts**:
    before a page becomes a pagetable, all writeable mappings of it must be gone.
    `_get_page_type()` drops writeability and flushes the TLB so no cached
    writeable translation survives. The invariant is that the writeability-removal
    and the TLB flush form an atomic step relative to the guest. XSA-401 is a
    **TLB-flush-ordering race**: the flush happens too early, leaving a window in
    which the guest (on another vCPU) re-establishes the read/write mapping before
    writeability is actually prohibited. The guest then holds a writeable mapping
    to a page Xen now treats as a pagetable — defeating the type system.

The boundary crossed is the atomicity of PV pagetable type promotion.

## Walkthrough

Public reference: Xen Security Advisory 401 and NVD CVE-2022-26362 (Jann Horn,
Project Zero). Conceptual path (advisory states the class):

1. As a PV guest, drive `_get_page_type()` on a target page while racing from a
   second vCPU.
2. Re-create a writeable mapping of the page inside the early-flush window.
3. After the page is promoted to a pagetable type, use the retained writeable
   mapping to edit pagetable entries and gain full host control.

!!! warning
    Historical, patched issue documented for the bug class. Conceptual only.

## Detection

- Runtime detection is difficult (timing race). Watch for PV guests heavily
  exercising pagetable pin/type-change operations across multiple vCPUs.
- Integrity monitoring of read-only PV pages.

## Mitigation

- Apply `xsa401` patches (xen-unstable, Xen 4.13.x–4.16.x). XSA-402 logically
  depends on XSA-401 being in place first.
- Workaround: disable x86 PV guest support; run only HVM/PVH.
- Affected: all Xen, x86 PV guests only.

## References

- Xen Security Advisory 401, "x86: race in PV pagetable type-reference handling /
  early TLB flush", <https://xenbits.xen.org/xsa/advisory-401.html>
- NVD, CVE-2022-26362, <https://nvd.nist.gov/vuln/detail/CVE-2022-26362>
