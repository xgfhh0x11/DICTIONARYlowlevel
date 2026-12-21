# VMware shader translator out-of-bounds read (CVE-2019-5516)

> An out-of-bounds condition in the vertex-shader functionality lets a crafted shader cause a denial of service (and potential info disclosure).

## Mechanism

!!! note "The invariant that is crossed"
    The vertex-shader path in the 3D translator parses guest-supplied vertex
    shader programs. The boundary protected is **guest → host availability /
    confidentiality**. CVE-2019-5516 is an out-of-bounds access tied to vertex
    shader handling: a malformed vertex shader supplied from the guest drives the
    translator to access memory outside the bounds of its input, producing a
    denial-of-service (and, per the advisory class, potential information
    disclosure). The root cause is missing validation of guest-controlled
    shader structure before it is parsed.

Requires 3D graphics enabled in the guest; impact is DoS / possible info
disclosure of the attacker's own VM (reported by Piotr Bania of Cisco Talos,
TALOS-2019-0762).

## Walkthrough

High-level, from VMSA-2019-0006 and the public Talos advisory:

1. With 3D acceleration enabled, the guest submits a specially crafted vertex
   shader.
2. The translator processes attacker-controlled descriptors and accesses memory
   out of bounds.
3. The malformed input causes a fault (DoS) or, in the broader vulnerability
   class, surfaces adjacent data.

## Detection

- `vmware.log` vertex-shader / 3D translation errors and `vmx` crashes for a
  specific guest.
- Repeated 3D pipeline faults or shader-compile errors in guest logs.
- Host monitoring for `vmware-vmx` instability following 3D activity.

## Mitigation

- Apply VMSA-2019-0006: ESXi 6.5/6.7, Workstation 14.1.6/15.0.3, Fusion
  10.1.6/11.0.3.
- Workaround: disable 3D-acceleration (default-off ESXi, default-on
  Workstation/Fusion).
- Keep 3D acceleration off for untrusted guests.

## References

- [VMSA-2019-0006 (VMware advisory)](https://www.vmware.com/security/advisories/VMSA-2019-0006.html)
- [Cisco Talos TALOS-2019-0762](https://talosintelligence.com/vulnerability_reports/TALOS-2019-0762)
