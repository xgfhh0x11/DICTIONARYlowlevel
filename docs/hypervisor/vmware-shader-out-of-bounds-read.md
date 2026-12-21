# VMware shader out-of-bounds read (CVE-2020-3970)

> An out-of-bounds read in the 3D-graphics shader path lets a non-admin guest crash the VMX process (partial DoS).

## Mechanism

!!! note "The invariant that is crossed"
    With 3D acceleration enabled, the hypervisor compiles/translates guest-supplied
    shader programs. The boundary protected is **guest → host VMX stability /
    confidentiality**. CVE-2020-3970 is an out-of-bounds *read* in the shader
    handling: a crafted shader makes the translator index past the bounds of an
    input buffer. Because the parsing code trusts a guest-controlled
    length/offset, it reads memory it should not, which in this case dereferences
    invalid memory and crashes the `vmx` process — a partial denial of service.
    The invariant violated is spatial memory safety on attacker-controlled input.

Rated Moderate (CVSS 4.0): non-administrative guest access, DoS impact (VMX
crash), 3D graphics must be enabled.

## Walkthrough

High-level, from VMSA-2020-0015 (reported by Wei Lei and anhdaden, STAR Labs / ZDI):

1. From a guest with 3D graphics enabled, submit a malformed shader through the
   SVGA 3D interface.
2. The shader translator parses guest-controlled descriptors and reads outside
   the intended buffer.
3. The invalid access faults, terminating the `vmx` worker — the VM's host-side
   process dies (partial DoS).

## Detection

- `vmware.log` showing `vmx` crashes/backtraces correlated with 3D/shader
  activity; repeated VM resets.
- Host process monitoring for `vmware-vmx` aborts tied to a specific guest.
- Spikes in malformed shader submissions or 3D-pipeline errors in guest GPU logs.

## Mitigation

- Apply VMSA-2020-0015: ESXi 6.5/6.7/7.0, Workstation 15.5.5, Fusion 11.5.5.
- Workaround: disable 3D acceleration (VM > Settings > Display, uncheck
  "Accelerate 3D graphics"); it is off by default on ESXi.
- Do not expose 3D acceleration to untrusted guests.

## References

- [VMSA-2020-0015 (VMware advisory)](https://www.vmware.com/security/advisories/VMSA-2020-0015.1.html)
- [Tenable: CVE-2020-3970](https://www.tenable.com/cve/CVE-2020-3970)
