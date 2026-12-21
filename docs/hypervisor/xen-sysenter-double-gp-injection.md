# Xen SYSENTER double #GP injection (CVE-2020-25596)

> Xen XSA-339 / CVE-2020-25596: Xen's software SYSENTER state-sanitization path injects a #GP fault but delivers it to the PV guest twice, turning a user-mode fault into a kernel-privilege fault — malicious/buggy userspace crashes the guest kernel (VM DoS).

## Mechanism

!!! note
    On x86 PV guests, the SYSENTER instruction needs software state
    sanitization by Xen because SYSENTER does not save enough state. When the
    sanitization detects a problem it injects a general-protection (#GP) fault
    back to the guest. The invariant is that the fault is delivered once, at the
    correct privilege (user) so the guest kernel can convert it to a user signal.
    XSA-339 is a **double-delivery bug**: Xen incorrectly injects the #GP **twice**,
    and the second delivery arrives at kernel privilege rather than user. A
    kernel-privilege #GP is typically fatal (not convertible to a signal), so the
    guest kernel panics.

The boundary crossed is correct fault delivery/privilege within the guest,
yielding a VM-level denial of service.

## Walkthrough

Public reference: Xen Security Advisory 339 and NVD CVE-2020-25596. Conceptual
path (advisory states the class):

1. From unprivileged userspace in an x86 PV guest on SYSENTER-capable hardware,
   execute SYSENTER in a way that triggers Xen's sanitization #GP injection.
2. Xen delivers the #GP twice; the second arrives at kernel privilege.
3. The guest kernel treats the kernel-mode #GP as fatal and panics — VM DoS.

!!! warning
    Historical, patched issue documented for the bug class. Conceptual only. Impact
    is confined to the originating VM (no host compromise).

## Detection

- Guest-kernel panics / crashes traceable to SYSENTER-originated #GP faults from
  userspace; recurring single-VM crashes on PV guests.
- Affects only x86 PV guests on Intel/Centaur/Shanghai CPUs (not AMD/Hygon).

## Mitigation

- Apply `xsa339.patch` (Xen 4.10 through current), which delivers the fault once
  at the correct privilege.
- Workaround: run x86 PVH/HVM guests instead of PV.
- Affected: all Xen 3.2+, x86 PV guests only; SYSENTER-in-64-bit-mode CPUs.

## References

- Xen Security Advisory 339, "x86 pv guest kernel DoS via SYSENTER",
  <https://xenbits.xen.org/xsa/advisory-339.html>
- NVD, CVE-2020-25596, <https://nvd.nist.gov/vuln/detail/CVE-2020-25596>
