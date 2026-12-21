# VirtualBox Core escape (CVE-2023-22100)

> A local, high-privileged guest can exploit a VirtualBox Core flaw to read host-accessible data and crash the hypervisor — a scope-changing (guest-to-host) issue.

## Mechanism

!!! note "Bug class / invariant"
    VirtualBox runs guest device/instruction emulation inside the host VMM process. The invariant
    is that a guest must not be able to influence host memory or stability beyond its VM. NVD
    assigns no CWE to CVE-2023-22100, but its CVSS profile is **scope-changed** (S:C) with **high
    confidentiality and high availability** impact — i.e. the guest reaches across the guest→host
    boundary.

    Conceptually this is the classic emulator trust gap: a guest-controlled value consumed by a
    host emulation path is not fully validated, letting the guest read host-side data it should
    not and/or destabilize the VMM. The "Core" component label and scope change reflect the
    cross-boundary nature.

## Walkthrough

!!! warning "Conceptual only"
    High-level model from NVD; Oracle does not publish CPU root-cause detail. No exploit,
    offsets, or gadgets are provided.

1. **Reach the vulnerable Core emulation path** as a privileged guest user.
2. **Supply malformed input** that a host-side emulator consumes without complete validation.
3. **Cross the boundary:** the mis-handled input lets the guest read host-accessible data and/or
   fault the hypervisor (CVSS C:H, A:H, scope changed).

## Detection

!!! note "Host / telemetry signals"
    - **VMM crashes:** repeated `VirtualBoxVM`/`VBoxHeadless` faults tied to one guest; collect
      crash dumps and VBox.log.
    - **Anomalous guest behavior:** a guest issuing malformed device/instruction sequences in
      bursts.
    - **EDR on host:** unexpected memory access patterns or restarts of the VMM process.

## Mitigation

!!! note "Patch & hardening"
    - **Apply the Oracle patch.** Fixed in VirtualBox **7.0.12** (Oracle Critical Patch Update,
      October 2023).
    - **Keep VirtualBox current** via Oracle Critical Patch Updates.
    - **Only run trusted guests;** treat the host as a high-value isolation boundary.
    - **Least-privilege the VMM process** on the host to contain a compromise.

## References

- [NVD — CVE-2023-22100](https://nvd.nist.gov/vuln/detail/CVE-2023-22100)
- [Oracle Critical Patch Update Advisory — October 2023](https://www.oracle.com/security-alerts/cpuoct2023.html)
