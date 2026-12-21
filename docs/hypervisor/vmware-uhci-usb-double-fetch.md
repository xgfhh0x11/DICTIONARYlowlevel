# VMware UHCI USB double-fetch (CVE-2021-22041)

> A double-fetch (TOCTOU) in the UHCI USB controller lets a privileged guest race shared-memory descriptors and execute code as the host VMX process.

## Mechanism

!!! note "The invariant that is crossed"
    The emulated UHCI USB controller reads transfer descriptors from guest memory
    that the guest can still modify concurrently. The boundary protected is
    **guest → host (VMX) code execution**. CVE-2021-22041 is a double-fetch /
    TOCTOU: the emulator reads a length or pointer field from guest memory once
    to validate it, then reads it again to use it. Between the two fetches a
    second guest thread changes the value, so the value that passed validation is
    not the value that is acted upon. The emulator then operates on an
    out-of-range or attacker-chosen size, corrupting host memory. The violated
    invariant is atomicity of validate-then-use over guest-shared memory.

Rated Important (CVSS 8.4). Requires local administrative privileges in the guest
and an isochronous USB endpoint exposed to the VM; fixed in VMSA-2022-0004 (part
of the Tianfu Cup cluster).

## Walkthrough

High-level, from VMSA-2022-0004:

1. From an admin-privileged guest with an isochronous USB endpoint available,
   place a UHCI descriptor in guest-shared memory.
2. Concurrently race the emulator: let validation read a benign value, then flip
   the field before the second fetch uses it.
3. The emulator acts on the malicious value, producing an out-of-bounds
   operation in the host VMX process that is escalated to code execution.

See the double-fetch primitive
(`../primitive/double-fetch-shared-memory-ring-toctou-from-guest-memory.md`);
exploit specifics omitted.

## Detection

- `vmware.log` and host crash dumps for `vmware-vmx` aborts tied to USB/UHCI
  activity.
- Anomalous, high-rate UHCI descriptor mutation from a guest (racing behavior).
- EDR flagging anomalous VMX-process execution following USB device activity.

## Mitigation

- Apply VMSA-2022-0004 (ESXi, Workstation 16.2.0+, Fusion 12.2.0+).
- Remove virtual USB controllers / isochronous USB passthrough from untrusted
  VMs to eliminate the reachable surface.
- Where feasible, emulators should copy guest descriptors once into a private
  buffer (single-fetch) to close the race.

## References

- [VMSA-2022-0004 (VMware advisory)](https://www.vmware.com/security/advisories/VMSA-2022-0004.html)
- [Rapid7: CVE-2021-22041 (Workstation)](https://www.rapid7.com/db/vulnerabilities/vmsa-2022-0004-cve-2021-22041-workstation/)
- [The Register: VMware patches critical (Tianfu Cup) vulns](https://www.theregister.com/2022/02/17/vmware_vulns_tianfu/)
