# Xen shadow-mode wrong TLB flush condition (CVE-2022-33745)

> Xen XSA-408 / CVE-2022-33745: an XSA-401 refactor changed a variable's meaning mid-function, producing an incorrect TLB-flush condition for x86 PV guests in shadow-paging mode — necessary flushes are omitted, letting a guest exhaust host memory and crash it (DoS).

## Mechanism

!!! note
    Shadow paging is used for live migration and as an L1TF workaround; Xen
    maintains shadow page tables and must flush the TLB whenever it changes them.
    The invariant is that the flush condition correctly identifies every case
    requiring invalidation. XSA-408 is a **refactor-induced logic error**: while
    reworking code for the XSA-401 fix, the meaning of a variable changed between
    its old and new positions, so the resulting TLB-flush condition is wrong and
    **omits flushes where they are necessary**. Stale shadow translations / leaked
    shadow memory accumulate, leading to host memory exhaustion (privesc and info
    leak not excluded).

The boundary crossed is correct TLB/shadow invalidation, undermining host
availability.

## Walkthrough

Public reference: Xen Security Advisory 408 and NVD CVE-2022-33745. Conceptual
path (advisory states the class):

1. Run an x86 PV guest under shadow paging (e.g. during migration or L1TF
   mitigation).
2. Drive pagetable activity that should trigger a shadow TLB flush but, under the
   buggy condition, does not.
3. Stale state / unfreed shadow memory accumulates until the host exhausts memory
   and crashes.

!!! warning
    Historical, patched issue documented for the bug class. Conceptual only.

## Detection

- Growing hypervisor/shadow memory consumption and eventual OOM on hosts running
  PV guests in shadow mode (migration, L1TF workaround active).
- Correlate memory-exhaustion crashes with shadow-paged PV guests.

## Mitigation

- Apply `xsa408.patch` (Xen 4.14.x+) / `xsa408-4.13.patch` (4.13.x).
- Workaround: do not run x86 PV guests (only shadow-mode PV is affected).
- Affected: all Xen with the XSA-401 fix applied.

## References

- Xen Security Advisory 408, "x86 shadow paging: incorrect TLB flush condition",
  <https://xenbits.xen.org/xsa/advisory-408.html>
- NVD, CVE-2022-33745, <https://nvd.nist.gov/vuln/detail/CVE-2022-33745>
