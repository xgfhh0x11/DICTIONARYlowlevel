# Xen PV descriptor-table limit emulation privesc (CVE-2019-18425)

> Xen XSA-298 / CVE-2019-18425: Xen's emulation of 32-bit PV guest call-gate transitions fails to validate descriptor-table limits, letting 32-bit PV guest user mode install arbitrary descriptors and escalate to guest-kernel privilege.

## Mechanism

!!! note
    On 32-bit PV guests, Xen emulates user-mode call-gate transitions through the
    LDT/GDT. The invariant is that an emulated descriptor reference must respect
    the descriptor-table limit, so user mode cannot reach descriptors it does not
    own. XSA-298 is a **missing limit check in emulation**: when emulating 32-bit
    guest user-mode calls through call gates, Xen does not properly validate the
    descriptor-table limit, allowing unprivileged guest code to install arbitrary
    descriptors. This is especially reachable when the guest kernel did not itself
    install an LDT — the common default — so user mode can elevate to guest-kernel
    privilege.

The boundary crossed is the intra-guest user→kernel privilege boundary, broken by
unchecked descriptor-table emulation.

## Walkthrough

Public reference: Xen Security Advisory 298 and NVD CVE-2019-18425 (Andrew
Cooper, Citrix). Conceptual path (advisory states the class):

1. In a 32-bit PV guest where the kernel installed no LDT, execute a user-mode
   call-gate transition that Xen emulates.
2. The emulation skips the descriptor-table limit check, letting user mode
   install an arbitrary descriptor.
3. Use the controlled descriptor to run with guest-kernel privilege.

!!! warning
    Historical, patched issue documented for the bug class. Conceptual only.

## Detection

- 32-bit PV guests performing unusual call-gate / LDT operations; intra-guest
  privilege anomalies (this is a guest-internal escalation, limited host
  telemetry).
- Inventory which guests are 32-bit PV (the only affected configuration).

## Mitigation

- Apply `xsa298.patch` (Xen 4.12+ and version-specific variants for earlier
  releases).
- Affected: Xen 3.2+, **32-bit PV guests only** (64-bit PV, HVM, PVH and Arm
  unaffected). Run only HVM/PVH or 64-bit PV guests for untrusted tenants.

## References

- Xen Security Advisory 298, "missing descriptor table limit checking in x86 PV
  emulation", <https://xenbits.xen.org/xsa/advisory-298.html>
- NVD, CVE-2019-18425, <https://nvd.nist.gov/vuln/detail/CVE-2019-18425>
