# VirtualBox Core info disclosure (CVE-2022-21295)

> An improper-input-validation flaw in VirtualBox Core on Windows hosts lets a low-privileged local user read a subset of VirtualBox-accessible data (partial information disclosure).

## Mechanism

!!! note "Bug class / invariant"
    The invariant is that guest/low-privileged input must be validated before the host VMM acts on
    it, and that a low-privileged user must not read host-side data outside its boundary.
    CVE-2022-21295 (Windows hosts) is conceptually an **improper-input-validation** (CWE-20) issue
    in the Core component.

    Its CVSS profile is **low confidentiality only** (C:L, scope changed, PR:L): a low-privileged
    actor obtains *partial* unauthorized read access. The companion **CVE-2021-2306** is the same
    Core info-disclosure class but requires high privilege and has high confidentiality impact.

The conceptual root cause is a validation gap that lets attacker-influenced input expose a slice
of host-accessible memory/data to the guest/user — an
[information-leak / memory-disclosure](../primitive/information-leak-memory-disclosure.md)
primitive constrained to a subset of data.

## Walkthrough

!!! warning "Conceptual only"
    High-level model from NVD; Oracle does not publish CPU root-cause detail. No exploit is
    provided.

1. **Run as a low-privileged local user** on a Windows VirtualBox host.
2. **Exercise the under-validated Core path** with crafted input.
3. **Leak a subset of data:** the validation gap exposes some VirtualBox-accessible data the
   user should not see (CVSS C:L).

## Detection

!!! note "Host / telemetry signals"
    - **Access auditing** on Windows hosts: low-privileged accounts touching VirtualBox objects.
    - **Inventory:** flag Windows hosts on VirtualBox earlier than 6.1.32.
    - **EDR:** anomalous reads against VMM-owned handles/memory.

## Mitigation

!!! note "Patch & hardening"
    - **Apply the Oracle patch.** Fixed in VirtualBox **6.1.32** (Oracle Critical Patch Update,
      January 2022); CVE-2021-2306 fixed in **6.1.20** (April 2021 CPU).
    - **Keep VirtualBox current** via Oracle Critical Patch Updates.
    - **Restrict local logon** and apply least privilege on hosts running VirtualBox.

## References

- [NVD — CVE-2022-21295](https://nvd.nist.gov/vuln/detail/CVE-2022-21295)
- [NVD — CVE-2021-2306](https://nvd.nist.gov/vuln/detail/CVE-2021-2306)
- [Oracle Critical Patch Update Advisory — January 2022](https://www.oracle.com/security-alerts/cpujan2022.html)
