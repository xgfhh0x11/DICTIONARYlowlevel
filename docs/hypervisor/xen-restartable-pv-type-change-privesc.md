# Xen restartable PV type-change privesc (CVE-2019-19580)

> Xen XSA-310 / CVE-2019-19580: corner cases missed by the XSA-299 fix for restartable PV page type-change operations mishandle partial-validation flags and extra type references — a malicious PV guest administrator escalates to host privilege.

## Mechanism

!!! note
    PV pagetable safety rests on per-page **type reference counts** and on
    validation/de-validation being **restartable** (preemptible) without losing
    accounting. XSA-299 made type changes restartable; XSA-310 fixes **corner
    cases it missed**. The invariant is that across restart, partial-validation
    flags in `alloc_lN_table`/`free_lN_table`, vCPU page destruction, and
    `relinquish_memory` keep type references exactly balanced. The bug leaves
    those references inconsistent (e.g. an extra type ref retained), letting a
    guest reach a state where a page is simultaneously writeable and typed as a
    pagetable — collapsing the type system.

The boundary crossed is the integrity of restartable PV type-reference
accounting.

## Walkthrough

Public reference: Xen Security Advisory 310 and NVD CVE-2019-19580. Conceptual
path (advisory states the class):

1. As a PV guest, drive restartable type-change operations (allocation/free of LN
   tables, vCPU teardown) so Xen preempts and resumes them.
2. Exploit the mishandled partial flags / leftover type reference across the
   restart to desynchronise type counts.
3. Use the inconsistency to obtain writeable access to a page typed as a
   pagetable, escalating to host privilege.

!!! warning
    Historical, patched issue documented for the bug class. Conceptual only.

## Detection

- PV guests intensively exercising pagetable type changes / vCPU teardown;
  hypervisor type-reference assertions where instrumented.
- Integrity monitoring of pages that must remain read-only under PV.

## Mitigation

- Apply the three XSA-310 patches (vcpu page destruction, partial-flags retention
  in table alloc/free, extra type-ref handling in `relinquish_memory`); Xen
  4.8–4.13 and unstable.
- Workaround: run only HVM/PVH guests, or PV guests in shim mode.
- Affected: all security-supported Xen, x86 PV guests only.

## References

- Xen Security Advisory 310, "Further issues with restartable PV type change
  operations", <https://xenbits.xen.org/xsa/advisory-310.html>
- NVD, CVE-2019-19580, <https://nvd.nist.gov/vuln/detail/CVE-2019-19580>
