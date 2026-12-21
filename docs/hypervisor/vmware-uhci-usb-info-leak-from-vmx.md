# VMware UHCI USB info leak from VMX (CVE-2024-22255)

> An information-disclosure flaw in the UHCI USB controller lets an admin guest leak memory from the host VMX process.

## Mechanism

!!! note "The invariant that is crossed"
    The emulated UHCI USB controller copies data between guest-described buffers
    and host-side buffers in the VMX process. The boundary protected is **guest →
    host memory confidentiality**. CVE-2024-22255 is an information-disclosure
    bug: a guest-controlled length/offset (or an over-read of a host buffer) makes
    the emulator return more host memory to the guest than intended, leaking
    contents of the VMX process. Such leaks are valuable because they expose host
    pointers/layout that defeat ASLR and seed a subsequent memory-corruption
    escape. The violated invariant is that the device must never return
    uninitialized or out-of-region host memory to the guest.

Rated Important (CVSS 7.1). Requires administrative access to the VM. Fixed in
VMSA-2024-0006 alongside the UHCI/XHCI UAF escapes (CVE-2024-22252/22253).

## Walkthrough

High-level, from VMSA-2024-0006:

1. From an admin-privileged guest, program UHCI transfers whose size/region
   description causes the emulator to read beyond intended host data.
2. The emulator copies that host memory back into a guest-visible buffer.
3. The guest reads the leaked VMX-process memory (pointers/secrets), typically as
   the info-leak stage of a larger escape chain.

## Detection

- `vmware.log` USB/UHCI anomalies for a guest; correlate with the same guest
  later attempting corruption (chain behavior).
- Host telemetry for unusual UHCI transfer descriptor patterns or oversized
  reads.
- EDR monitoring of `vmware-vmx` for the leak→corrupt sequence.

## Mitigation

- Apply VMSA-2024-0006 (ESXi 7.0/8.0, Workstation 17.x, Fusion 13.x).
- Remove virtual USB controllers from untrusted VMs.
- Maintain host ASLR so a single leak is less immediately useful.

## References

- [VMSA-2024-0006 (VMware advisory)](https://www.vmware.com/security/advisories/VMSA-2024-0006.html)
- [Rapid7: CVE-2024-22255](https://www.rapid7.com/db/vulnerabilities/vmsa-2024-0006-cve-2024-22255/)
- [GitHub Advisory: CVE-2024-22255](https://github.com/advisories/GHSA-3hfr-246f-6fxv)
