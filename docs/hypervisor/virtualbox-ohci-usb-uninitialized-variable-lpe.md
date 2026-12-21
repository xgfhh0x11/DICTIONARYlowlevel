# VirtualBox OHCI USB uninitialized variable LPE (CVE-2020-2575)

> VirtualBox's OHCI USB controller emulation uses memory before properly initializing it, giving a privileged guest a privilege-escalation primitive into the host VMM context (typically chained for a full escape).

## Mechanism

!!! note "Bug class / invariant"
    VirtualBox emulates an **OHCI** USB host controller in the VMM. The invariant is that memory
    is fully initialized before it is read and acted upon. CVE-2020-2575 is a **use of
    uninitialized resource** (CWE-908): during OHCI endpoint data processing the code accesses
    memory it never properly initialized.

    Because the uninitialized contents can be influenced or leaked, the bug provides a primitive an
    attacker can leverage — conceptually an
    [access of uninitialized pointer / data](../primitive/access-of-uninitialized-pointer.md). ZDI
    notes it must be **chained with other bugs** to reach full host code execution; on its own it
    is a privilege-escalation step into the hypervisor context.

The conceptual root cause is missing initialization on an emulation path, a subtle but classic
source of leaks and corruptible state.

## Walkthrough

!!! warning "Conceptual only"
    High-level model from the ZDI advisory (ZDI-20-582) and NVD. No exploit, offsets, or gadgets
    are provided.

1. **Drive the OHCI endpoint processing** from a privileged guest with crafted USB activity.
2. **Reach the uninitialized read.** The emulation path uses memory that was never initialized.
3. **Leverage the stale/influenced contents** as an exploitation primitive (info leak / corruptible
   state).
4. **Chain to escape.** Combined with another bug, this escalates toward host code execution
   (CVSS scope changed, C:H/I:H/A:H, high attack complexity).

## Detection

!!! note "Host / telemetry signals"
    - **VMM instability** correlated with guest USB/OHCI activity; collect dumps and VBox.log.
    - **Anomalous USB device emulation traffic** from a guest.
    - **EDR:** memory anomalies in the VirtualBox VMM.

## Mitigation

!!! note "Patch & hardening"
    - **Apply the Oracle patch.** Fixed in VirtualBox **5.2.40 / 6.0.20 / 6.1.6** (Oracle CPU,
      April 2020).
    - **Keep VirtualBox current** via Oracle Critical Patch Updates.
    - **Disable USB controllers** a VM does not need; prefer the minimal USB controller model.
    - **Only run trusted guests;** least-privilege the VMM to contain a chained escape.

## References

- [NVD — CVE-2020-2575](https://nvd.nist.gov/vuln/detail/CVE-2020-2575)
- [Zero Day Initiative — ZDI-20-582: VirtualBox OHCI Uninitialized Variable Privilege Escalation](https://www.zerodayinitiative.com/advisories/ZDI-20-582/)
