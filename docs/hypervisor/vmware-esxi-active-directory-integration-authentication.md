# VMware ESXi Active Directory integration authentication bypass (CVE-2024-37085)

> Domain-joined ESXi hosts implicitly trust any AD group literally named "ESX Admins", so an attacker who can create or rename such a group grants themselves full host admin.

## Mechanism

!!! note "Bug class: implicit trust of an attacker-controllable name (authorization bypass)"
    When an ESXi host is joined to Active Directory, it maps a designated AD group to the
    local **Administrator** role. By default ESXi resolves this mapping **by group name**
    — the literal string `ESX Admins` — rather than by an immutable identifier (the AD
    object **SID**). The host does not require that the group pre-exist, was provisioned by
    an ESXi admin, or maps to a stable SID; membership of *whatever* group currently bears
    that name is granted host-admin rights on the next authorization.

    The boundary crossed is **unauthenticated/low-privileged AD principal -> ESXi host
    administrator**. The violated invariant is **"authorization must bind to an immutable,
    admin-provisioned identity, not to a mutable display name an attacker can mint."**
    Anyone with AD rights to create or rename a group controls the name `ESX Admins`, and
    therefore controls who is an ESXi admin.

## Walkthrough

??? example "High-level conceptual reproduction (from Microsoft's threat-intel writeup)"
    The attacker is assumed to already hold AD rights sufficient to create or rename a
    group (a common post-compromise position). Microsoft documented three variants:

    1. **Re-create / create the group.** If `ESX Admins` does not exist (or was deleted),
       create it in AD and add an attacker-controlled account. ESXi trusts the new group on
       next auth and grants full host admin.
    2. **Rename an existing group.** Rename any group the attacker already controls to
       `ESX Admins`; its existing members inherit host-admin rights.
    3. **No privilege refresh.** Even after a defender reconfigures ESXi to use a different
       management group, prior `ESX Admins` members may **retain** admin until state is
       refreshed — the assignment is sticky.

    The observed end goal in the wild was **mass VM encryption**: ransomware crews
    (tracked as Storm-0506, Storm-1175, Octo Tempest, Manatee Tempest) used host admin to
    reach the datastore and encrypt VMDKs directly on the hypervisor.

    !!! warning "This is an authorization design flaw, not memory corruption"
        There is no overflow or gadget chain here. The "exploit" is ordinary AD group
        administration. That is precisely why it is dangerous: it leaves clean,
        admin-looking audit trails.

## Detection

- **AD / domain-controller logs:** Creation of, or rename **to**, a group named
  `ESX Admins` (Windows Security event **4727** group created, **4737** group changed,
  **4728/4732** member added). Any such event is high-signal because the name is
  ESXi-specific and should be tightly controlled.
- **ESXi authentication logs:** On the host, `/var/log/auth.log` and the Likewise/AD
  integration logs (`/var/log/likewise/` , `lsass`/`lwsmd`) show domain-group logins
  resolving to the Administrator role. Watch for **new** principals authenticating as host
  admin via AD.
- **`hostd.log` / `vpxa.log`:** Unexpected privileged operations (datastore browse, VM
  power-off, file writes to VMDK paths) initiated by an AD-sourced principal.
- **Behavioral:** Mass VM power-off followed by datastore file modification is the classic
  ransomware pattern that this bypass enables.

## Mitigation

!!! note "Patch"
    Apply fixes per **VMSA-2024-0014**: ESXi 8.0 Update 3 fixes it; affected lines include
    ESXi 7.0 and 8.0 (and corresponding VMware Cloud Foundation 4.x/5.x). CISA added this
    CVE to the **Known Exploited Vulnerabilities** catalog, so prioritize patching.

- **Disable implicit auto-add:** Set the documented advanced option so ESXi no longer
  auto-grants the named group:
  `Config.HostAgent.plugins.hostsvc.esxAdminsGroupAutoAdd = false`.
- **Re-bind to an explicit, controlled group:** Configure
  `Config.HostAgent.plugins.hostsvc.esxAdminsGroup` to a non-default, tightly governed
  group name, and validate the binding after any reconfiguration (because of the
  no-refresh behavior).
- **Tighten AD:** Restrict who can create/rename groups; alert on any group named
  `ESX Admins`; enforce MFA on privileged AD accounts; isolate admin credentials.
- **Prefer SID-based / vCenter-mediated access** and least-privilege host roles over
  name-matched group trust.

## References

- [NVD: CVE-2024-37085](https://nvd.nist.gov/vuln/detail/CVE-2024-37085)
- [Microsoft: Ransomware operators exploit ESXi hypervisor vulnerability for mass encryption](https://www.microsoft.com/en-us/security/blog/2024/07/29/ransomware-operators-exploit-esxi-hypervisor-vulnerability-for-mass-encryption/)
- [CISA Known Exploited Vulnerabilities Catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)
