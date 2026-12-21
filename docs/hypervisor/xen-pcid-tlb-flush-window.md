# Xen PCID TLB flush window (CVE-2019-17346)

> Xen XSA-292 / CVE-2019-17346: with PCID acceleration enabled, a timing window during a vCPU context switch lets stale TLB entries from the outgoing address space survive — a PV guest may achieve info leak, host crash, or privilege escalation.

## Mechanism

!!! note
    PCID (Process-Context Identifiers) lets the CPU tag TLB entries by address
    space so switches need not flush everything, improving performance. Xen's
    PCID support performs a full TLB flush and then switches address space, but
    not atomically. The invariant is that no TLB entry belonging to the outgoing
    address space survives into the incoming one. XSA-292 is a **flush/switch
    ordering window**: between the full flush and the actual switch, *additional*
    TLB entries from the address space being switched away from can be
    accumulated and are never subsequently purged. A PV guest can leverage these
    stale translations to access memory of another context.

The boundary crossed is per-address-space TLB isolation, broken by a non-atomic
flush-then-switch sequence.

## Walkthrough

Public reference: Xen Security Advisory 292 and NVD CVE-2019-17346. Conceptual
path (advisory states the class):

1. On hardware with PCID/INVPCID and Xen PCID acceleration enabled, induce vCPU
   context switches involving the target address space.
2. Arrange activity that populates the TLB in the flush→switch window so stale
   entries persist after the switch.
3. Use the surviving translations to read other-guest memory (info leak), corrupt
   state, or crash the host.

!!! warning
    Historical, patched issue documented for the bug class. Conceptual only.

## Detection

- Anomalous cross-context memory disclosure or host instability on Xen builds
  with PCID acceleration; hard to observe directly at runtime.
- Inventory whether `pcid`/`invpcid` acceleration is enabled on PV-hosting hosts.

## Mitigation

- Apply `xsa292.patch` (backported to 4.7.6, 4.8.4+, 4.9.3+, 4.10.2+, 4.11.x and
  unstable).
- Workarounds: boot with `pcid=0` or `invpcid=0`; run only HVM/PVH guests.
- Affected: x86 PV guests on PCID-capable hardware (HVM/PVH and ARM unaffected).

## References

- Xen Security Advisory 292, "x86: insufficient TLB flushing when using PCID",
  <https://xenbits.xen.org/xsa/advisory-292.html>
- NVD, CVE-2019-17346, <https://nvd.nist.gov/vuln/detail/CVE-2019-17346>
