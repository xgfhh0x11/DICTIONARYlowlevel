# Xen linear pagetable refcount reset on resume (CVE-2019-19578)

> Xen XSA-309 / CVE-2019-19578: when Xen resumes validation of a partially-validated PV page table it incorrectly drops `linear_pt_entry` counts, letting a PV guest build prohibited linear-pagetable chains — host crash (DoS), with privesc/info-leak not excluded.

## Mechanism

!!! note
    To bound the linear-pagetable hazard, Xen tracks a per-page
    `linear_pt_entry` count so a pagetable cannot simultaneously point to, and be
    pointed at by, other pagetables. The invariant is that these counts stay
    accurate across every validation path. XSA-309 is a **bookkeeping bug on the
    resume path**: pagetable validation is preemptible, and when Xen *resumes*
    validating a partially-validated table it incorrectly drops some
    `linear_pt_entry` counts. With the counts wrong, the guest can recreate the
    exact linear-pagetable chains the counts were meant to forbid, reopening the
    XSA-240-class hazard.

The boundary crossed is the integrity of the reference-count accounting that
enforces PV pagetable safety.

## Walkthrough

Public reference: Xen Security Advisory 309 and NVD CVE-2019-19578. Conceptual
path (advisory states the class):

1. As a PV guest, begin validation of a large page table so Xen preempts and
   marks it partially validated.
2. Arrange resumption such that `linear_pt_entry` counts are dropped incorrectly.
3. Exploit the now-inconsistent counts to establish a forbidden linear-pagetable
   chain.
4. The resulting state lets the guest crash the host; privilege escalation /
   information leak are not excluded.

!!! warning
    Historical, patched issue documented for the bug class. Conceptual only.

## Detection

- Hypervisor crashes correlated with PV guests performing large/preemptible
  pagetable validations followed by linear-pagetable creation.
- Integrity monitoring of pagetable type/refcount accounting where instrumented.

## Mitigation

- Apply `xsa309.patch` (Xen 4.8 through unstable).
- Disable linear pagetables via `CONFIG_PV_LINEAR_PT=n` or `pv-linear-pt=false`.
- Affected: all Xen, x86 PV guests only (HVM/PVH and ARM unaffected); only
  relevant where linear pagetables are enabled. NetBSD uses them; Linux/MiniOS
  do not. Prefer HVM/PVH for untrusted guests.

## References

- Xen Security Advisory 309, "Linear pagetable use / entry miscounts on resumed
  validation", <https://xenbits.xen.org/xsa/advisory-309.html>
- NVD, CVE-2019-19578, <https://nvd.nist.gov/vuln/detail/CVE-2019-19578>
