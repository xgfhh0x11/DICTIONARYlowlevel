# Xen memory_exchange OOB / privesc (CVE-2017-7228)

> Xen XSA-212 / CVE-2017-7228: an insufficient bounds check on the `XENMEM_exchange` hypercall lets a malicious 64-bit PV guest read/write hypervisor memory beyond its guest array — privilege escalation, host crash, or info leak.

## Mechanism

!!! note
    The `XENMEM_exchange` hypercall lets a guest swap a set of page frames for a
    differently-ordered set, operating over guest-supplied arrays. The invariant
    is that all array indexing stays within the guest's own memory. XSA-212 is an
    **insufficient input check**: the fix for the earlier XSA-29 left a bound
    inadequate, so a caller can drive index/extent values that make Xen access
    memory *outside* the designated guest array. Because the out-of-bounds access
    lands in hypervisor-controlled memory, a 64-bit PV guest gains an
    out-of-bounds read/write primitive against Xen itself.

The boundary crossed is guest/hypervisor memory isolation via an arithmetic
bounds error in a memory-management hypercall.

## Walkthrough

Public reference: Xen Security Advisory 212, NVD CVE-2017-7228, and the Project
Zero discovery (Jann Horn, 2017). Conceptual path (advisory states the class):

1. As a 64-bit PV guest, invoke `XENMEM_exchange` with crafted extent/order and
   array parameters that pass the insufficient check.
2. Xen indexes past the guest array into hypervisor memory, yielding OOB access.
3. Leverage the OOB read/write to corrupt hypervisor state and escalate to full
   host control (or crash / leak data).

!!! warning
    Historical, patched issue documented for the bug class. Conceptual only — no
    offsets or exploit layout.

## Detection

- Hypervisor crashes or anomalous behaviour following `XENMEM_exchange` calls
  from 64-bit PV guests.
- Where hypercall auditing exists, flag `XENMEM_exchange` invocations with
  unusual order/extent combinations from untrusted PV guests.

## Mitigation

- Apply `xsa212.patch` (Xen 4.4.x through 4.8.x and unstable).
- Affected: all Xen, x86, **64-bit PV guests only** (HVM and 32-bit PV
  unaffected; ARM unaffected). Run only HVM / 32-bit PV guests for untrusted
  tenants; restrict guest kernel code execution where feasible.

## References

- Xen Security Advisory 212, "x86: broken check in memory_exchange() permits PV
  guest breakout", <https://xenbits.xen.org/xsa/advisory-212.html>
- NVD, CVE-2017-7228, <https://nvd.nist.gov/vuln/detail/CVE-2017-7228>
