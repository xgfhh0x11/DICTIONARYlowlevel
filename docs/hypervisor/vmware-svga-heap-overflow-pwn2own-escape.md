# VMware SVGA heap overflow Pwn2Own escape (CVE-2017-4902)

> A heap buffer overflow in the SVGA virtual graphics device lets a guest execute code on the host (Pwn2Own 2017 escape).

## Mechanism

!!! note "The invariant that is crossed"
    The SVGA device emulation manages host-side heap buffers sized from
    guest-supplied parameters. The boundary protected is **guest → host code
    execution**. CVE-2017-4902 is a heap buffer overflow: the emulator writes
    more data into a heap allocation than it can hold because a guest-controlled
    length is not validated against the buffer size. The overflow corrupts
    adjacent heap metadata or neighboring objects in the host process; controlling
    that adjacency yields a write/control-flow primitive, escalated to code
    execution on the host. The violated invariant is spatial memory safety of a
    host heap buffer driven by guest input.

Demonstrated at Pwn2Own 2017 (CanSecWest) by Team Sniper and Qihoo 360; fixed in
VMSA-2017-0006 (Mar 2017).

## Walkthrough

High-level, from VMSA-2017-0006 and Pwn2Own 2017 reporting:

1. The guest drives SVGA commands so a host heap buffer is allocated with one
   size but written with a larger, guest-controlled amount.
2. The overflow corrupts adjacent heap state in the VMX/host process.
3. With heap grooming, the corruption is steered into a control primitive and
   escalated to host code execution (guest escape).

See the generic primitive `../primitive/heap-overflow-to-arbitrary-read-write.md`;
exploit specifics omitted.

## Detection

- `vmware.log` and host crash dumps showing `vmware-vmx`/`vmware-vmware` aborts
  tied to SVGA activity.
- Host heap-corruption telemetry (page-heap, guard pages, allocator asserts).
- EDR flagging anomalous code execution or child processes from the VMX process.

## Mitigation

- Apply VMSA-2017-0006 (ESXi 6.5/5.5 patches, Workstation 12.5.5, Fusion 8.5.6).
- Disable unneeded device features; keep host allocator hardening enabled.
- Pair with host mitigations (`../mitigation/data-execution-prevention.md`,
  `../mitigation/address-space-layout-randomization.md`).

## References

- [VMSA-2017-0006 (Broadcom advisory)](https://support.broadcom.com/web/ecx/support-content-notification/-/external/content/SecurityAdvisories/0/24453)
- [Tenable: CVE-2017-4902](https://www.tenable.com/cve/CVE-2017-4902)
- [Rapid7: CVE-2017-4902 (Workstation)](https://www.rapid7.com/db/vulnerabilities/vmsa-2017-0006-cve-2017-4902-workstation/)
