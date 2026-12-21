# VMware shader translator multiple OOB reads (CVE-2019-5517)

> Multiple out-of-bounds reads in the 3D shader translator allow an authenticated guest to leak information or trigger a guest-VM DoS.

## Mechanism

!!! note "The invariant that is crossed"
    The shader translator converts guest-provided shader bytecode into a form the
    host GPU stack can use. The boundary protected is **guest → host
    confidentiality / availability**. CVE-2019-5517 is a *cluster* of
    out-of-bounds reads in that translator: several parsing routines use
    guest-controlled sizes/indices without sufficient bounds checking, so crafted
    shaders read beyond input buffers. Depending on the path, this leaks data
    (information disclosure) or faults (denial of service). The common root is
    repeated failures to enforce spatial bounds on attacker-controlled shader
    descriptors.

Requires a VM with 3D graphics enabled; impact is information disclosure or DoS
of the attacker's own VM.

## Walkthrough

High-level, from VMSA-2019-0005 / VMSA-2019-0006:

1. With 3D graphics enabled, the guest submits shaders crafted to hit the
   distinct OOB-read code paths in the translator.
2. Each path reads outside its intended buffer: some return adjacent memory to
   the guest (leak), others reach unmapped memory (crash → DoS).
3. The attacker uses the leak primitive for information disclosure or simply
   forces a DoS.

## Detection

- `vmware.log` shader/3D translation errors and `vmx` crashes correlated with a
  specific guest.
- Unusual volume of shader-compilation failures in guest GPU/driver logs.
- Host process-stability monitoring for repeated `vmware-vmx` faults.

## Mitigation

- Apply VMSA-2019-0005 / VMSA-2019-0006 updates for ESXi, Workstation, Fusion.
- Workaround: disable the 3D-acceleration feature (default-off on ESXi,
  default-on on Workstation/Fusion).
- Avoid enabling 3D acceleration for untrusted guests.

## References

- [VMSA-2019-0006 (VMware advisory)](https://www.vmware.com/security/advisories/VMSA-2019-0006.html)
- [Rapid7: CVE-2019-5517](https://www.rapid7.com/db/vulnerabilities/vmsa-2019-0006-cve-2019-5517/)
- [NVD: CVE-2019-5517](https://nvd.nist.gov/vuln/detail/CVE-2019-5517)
