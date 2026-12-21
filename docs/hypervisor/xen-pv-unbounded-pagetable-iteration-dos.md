# Xen PV unbounded pagetable iteration DoS (CVE-2018-12891)

> Xen XSA-264 / CVE-2018-12891: a few rarely-executed x86 PV MMU code paths omit preemption checks, so a multi-vCPU PV guest can force unbounded long-running pagetable operations and pin a physical CPU indefinitely (DoS).

## Mechanism

!!! note
    Long-running PV MMU operations are normally **preemptible**: Xen periodically
    checks whether it should yield so one guest cannot monopolise a physical CPU.
    The invariant is that every long-running pagetable path includes such a
    preemption check. XSA-264 is a **missing-preemption bug**: a few rarely-hit
    code paths in x86 PV MM handling lack the check. A malicious multi-vCPU guest
    can repeatedly drive these paths so the operation iterates without yielding,
    keeping a physical CPU busy indefinitely.

The boundary crossed is fair scheduling / host availability — guest-controlled
work runs unbounded inside the hypervisor.

## Walkthrough

Public reference: Xen Security Advisory 264 and NVD CVE-2018-12891. Conceptual
path (advisory states the class):

1. From a multi-vCPU PV guest, construct pagetable state that routes into one of
   the non-preemptible MM paths.
2. Repeatedly trigger that path so Xen iterates for a long time without a
   preemption point.
3. The physical CPU servicing the operation becomes unusable for an indefinite
   period — denial of service.

!!! warning
    Historical, patched issue documented for the bug class. Conceptual only.

## Detection

- A physical CPU stuck at ~100% in the hypervisor servicing one guest's MM
  operations; scheduler starvation / watchdog warnings.
- Correlate with multi-vCPU PV guests doing heavy pagetable manipulation.

## Mitigation

- Apply `xsa264.patch` (unstable) / `xsa264-4.10.patch` (4.10.x–4.6.x), which add
  the missing preemption checks.
- Workaround: run only HVM/PVH guests, or single-vCPU PV guests.
- Affected: Xen 3.4+, x86 multi-vCPU PV guests only (HVM/PVH, single-vCPU PV and
  Arm unaffected).

## References

- Xen Security Advisory 264, "preemption checks bypassed in x86 PV MM handling",
  <https://xenbits.xen.org/xsa/advisory-264.html>
- NVD, CVE-2018-12891, <https://nvd.nist.gov/vuln/detail/CVE-2018-12891>
