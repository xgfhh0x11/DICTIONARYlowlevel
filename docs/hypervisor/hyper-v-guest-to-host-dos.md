# Hyper-V guest-to-host DoS (CVE-2020-0751)

> A guest that feeds malformed data to a host-side Hyper-V handler fails its input validation and bugchecks the host — a guest-to-host denial of service with CVSS Scope:Changed.

## Mechanism

!!! note "Why the boundary breaks"
    Hyper-V's **root (parent) partition** runs the host kernel and the
    **Virtualization Service Providers (VSPs)** that back the guest's synthetic
    devices; the guest reaches them over **VMBus**. CVE-2020-0751 is an
    **improper input validation** flaw (CWE-20): NVD states Hyper-V "fails to
    properly validate specific malicious data from a user on a guest operating
    system." Because that handler runs in the host, a validation failure crashes
    the **host**, not just the guest — NVD encodes the crossing as
    **Scope:Changed (S:C)** with availability-only impact (host bugcheck). The
    related CVE-2020-0904 is the same class (CWE-20, S:C) differing in required
    privilege (PR:L vs PR:H) and patch month. The crossed invariant: *the host
    must validate all guest-supplied data before acting on it.*

## Walkthrough

!!! warning "No public weaponized PoC"
    Microsoft does not publish root-cause detail; the walkthrough is the
    conceptual path from the NVD/MSRC class. Some sources index CVE-2020-0751 to
    `vmswitch.sys`/VMBus, but that attribution is search-derived, not confirmed
    in the advisory body — so the component is left general.

1. A privileged actor in the guest emits malformed data over a synthetic-device
   channel / VMBus to the corresponding host-side handler.

2. The host handler fails to validate the data and reaches an unhandled error
   state.

3. The host kernel bugchecks (BSOD) — a guest-triggered host DoS affecting all
   VMs on that host.

## Detection

- **Host-side:** Unexpected host bugchecks correlated with a specific guest's
  synthetic-device / VMBus activity; crash-dump analysis pointing at a VSP /
  guest-data handler.
- **Behavioral:** A guest emitting malformed synthetic-device traffic is the
  observable trigger.

## Mitigation

- **Patch:** Apply the Microsoft updates (CVE-2020-0751, Feb 2020;
  CVE-2020-0904, Sep 2020) — the fixes add the missing validation.
- **Defense in depth:** Limit which guests run untrusted code on shared hosts;
  keep host patching current to bound DoS exposure.

## References

- [NVD — CVE-2020-0751](https://nvd.nist.gov/vuln/detail/CVE-2020-0751)
- [NVD — CVE-2020-0904](https://nvd.nist.gov/vuln/detail/CVE-2020-0904)
- [ZDI — February 2020 Security Update Review](https://www.zerodayinitiative.com/blog/2020/2/11/the-february-2020-security-update-review)
