# Xen AMD DBEXT debug-mask GDT breakpoint (CVE-2023-34327)

> On AMD/Hygon CPUs with Debug Extensions (DBEXT), mishandled debug-mask state lets an HVM guest inherit stale debug context (guest crash); a related flaw lets a PV guest set a breakpoint on the live GDT to lock the CPU.

## Mechanism

!!! note "Bug class / invariant"
    AMD DBEXT widens the debug-control MSRs with address-masking bits. Xen did not
    fully save/restore this extended debug state across vCPU context switches, so
    an **HVM vCPU could inherit incorrect debug-mask state from a previously
    scheduled vCPU** (CVE-2023-34327), causing a guest crash. A companion issue
    (CVE-2023-34328) lets a **PV guest place a hardware breakpoint on the live
    GDT**, combining with the older XSA-156 GDT/LDT breakpoint problem to lock the
    CPU. The invariant violated is that **per-vCPU debug state must be fully
    context-switched and guests must not be able to arm breakpoints on
    hypervisor-critical descriptor tables**.

## Walkthrough

!!! warning "Conceptual only"
    High-level reconstruction from XSA-444.

1. (34327) An HVM guest programs DBEXT-extended debug MSRs; on the next vCPU
   switch the extended bits are not properly restored, leaving stale debug context
   that faults the guest.
2. (34328) A PV guest kernel arms a debug breakpoint targeting the live GDT;
   repeated descriptor-table accesses trigger the breakpoint in a way that hangs
   the CPU.

## Detection

- Guests reprogramming AMD debug MSRs / DR registers at unusual rates.
- Per-domain crashes or CPU lockups on AMD/Hygon hosts correlated with one tenant.
- Host watchdog/NMI lockup events on DBEXT-capable hardware.

## Mitigation

- **Apply the XSA-444 patches** (Xen 4.16.x–4.17.x and unstable) which correctly
  context-switch the extended debug state and reject GDT breakpoints.
- For migration compatibility, hide the DBEXT feature from VMs.
- 34328 is benign on Xen 4.14+; 34327 affects Xen 4.5+ on DBEXT-capable
  (Steamroller-and-later) AMD/Hygon hardware.

## References

- [Xen Security Advisory XSA-444](https://xenbits.xen.org/xsa/advisory-444.html)
- [NVD: CVE-2023-34327](https://nvd.nist.gov/vuln/detail/CVE-2023-34327)
- [NVD: CVE-2023-34328](https://nvd.nist.gov/vuln/detail/CVE-2023-34328)
