# VirtualBox Core improper privilege management (CVE-2024-21121)

> An improper-privilege-management flaw (CWE-269) in VirtualBox Core lets a low-privileged local user read data accessible to VirtualBox beyond their privilege boundary.

## Mechanism

!!! note "Bug class / invariant"
    The invariant is that a low-privileged local user must not gain access to data or capabilities
    reserved for the VirtualBox VMM's higher privilege context. CVE-2024-21121 is classified as
    **CWE-269 Improper Privilege Management**: the Core component does not correctly constrain a
    low-privileged actor's access.

    Its scored impact is **confidentiality only** (CVSS C:H, scope changed, PR:L): despite the
    "privilege management" label, NVD models it as **information disclosure** — a low-privileged
    user reading data that should be out of reach — rather than code execution. The scope change
    reflects access crossing the intended privilege boundary.

The conceptual root cause is a missing or incorrect privilege/access check on an operation that
exposes VirtualBox-accessible data.

## Walkthrough

!!! warning "Conceptual only"
    High-level model from NVD; Oracle does not publish CPU root-cause detail. No exploit is
    provided.

1. **Run as a low-privileged local user** with the ability to log on to the infrastructure where
   VirtualBox executes.
2. **Invoke the under-protected operation** in the Core component.
3. **Read privileged data:** because the privilege check is inadequate, the user obtains
   unauthorized read access to all data accessible to VirtualBox (CVSS C:H).

## Detection

!!! note "Host / telemetry signals"
    - **Access auditing:** low-privileged accounts accessing VirtualBox resources/handles they
      should not.
    - **EDR:** unusual interaction with VirtualBox service/driver objects by non-admin users.
    - **Inventory:** flag hosts on VirtualBox versions earlier than 7.0.16.

## Mitigation

!!! note "Patch & hardening"
    - **Apply the Oracle patch.** Fixed in VirtualBox **7.0.16** (Oracle Critical Patch Update,
      April 2024).
    - **Keep VirtualBox current** via Oracle Critical Patch Updates.
    - **Restrict local logon** on hosts running VirtualBox; apply least privilege to accounts.

## References

- [NVD — CVE-2024-21121](https://nvd.nist.gov/vuln/detail/CVE-2024-21121)
- [Oracle Critical Patch Update Advisory — April 2024](https://www.oracle.com/security-alerts/cpuapr2024.html)
