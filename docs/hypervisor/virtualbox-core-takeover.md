# VirtualBox Core takeover (CVE-2023-22099)

> A local, high-privileged guest can exploit a VirtualBox Core flaw to take over VirtualBox (host-side compromise) plus cause DoS and unauthorized data read/modify.

## Mechanism

!!! note "Bug class / invariant"
    The invariant is that a guest must not be able to compromise the host VMM that owns it.
    CVE-2023-22099 is a VirtualBox **Core** flaw whose CVSS profile is **scope-changed** with full
    **C:H/I:H/A:H** impact — i.e. a guest-to-host *takeover*. NVD assigns no CWE; CISA-ADP
    enrichment maps it to **CWE-269 (Improper Privilege Management)**, which is the only public
    class signal.

    !!! warning "Mechanism not publicly detailed"
        Oracle does not publish CPU root-cause detail, and no ZDI advisory, PoC, or third-party
        technical analysis specific to CVE-2023-22099 could be confirmed. The mechanism is
        therefore described only at the impact/boundary level. (Note the distinct, *detailed*
        sibling [CVE-2023-22098](virtualbox-core-privilege-escalation.md), a virtio-net OOB
        write, fixed in the same release.)

Conceptually this is another instance of the guest→host emulation trust boundary being crossed
within the VirtualBox Core, escalating to host takeover.

## Walkthrough

!!! warning "Conceptual only"
    No public technical writeup exists for this specific CVE; the steps below are the generic
    boundary model implied by the CVSS metrics, not a confirmed reproduction.

1. **Run as a privileged guest user** with logon to the VM.
2. **Exercise the vulnerable Core path** with attacker-controlled input.
3. **Cross to the host:** the flaw yields host-side compromise (takeover), with unauthorized
   read/modify of host-accessible data and the ability to crash VirtualBox.

## Detection

!!! note "Host / telemetry signals"
    - **VMM crashes / anomalous behavior** tied to one guest; collect crash dumps and VBox.log.
    - **EDR on host:** unexpected child processes, handle creation, or memory anomalies in the
      VirtualBox VMM — emulation should never spawn processes.
    - **Inventory:** flag hosts on VirtualBox earlier than 7.0.12.

## Mitigation

!!! note "Patch & hardening"
    - **Apply the Oracle patch.** Fixed in VirtualBox **7.0.12** (Oracle Critical Patch Update,
      October 2023).
    - **Keep VirtualBox current** via Oracle Critical Patch Updates.
    - **Only run trusted guests;** treat the host as a high-value isolation boundary.
    - **Least-privilege the VMM process** to contain a successful takeover.

## References

- [NVD — CVE-2023-22099](https://nvd.nist.gov/vuln/detail/CVE-2023-22099)
- [Oracle Critical Patch Update Advisory — October 2023](https://www.oracle.com/security-alerts/cpuoct2023.html)
