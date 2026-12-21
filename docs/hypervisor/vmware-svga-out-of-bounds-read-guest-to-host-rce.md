# VMware SVGA out-of-bounds read guest-to-host RCE (CVE-2018-6974)

> An out-of-bounds read in the SVGA video device emulation can let guest software execute code on the host.

## Mechanism

!!! note "The invariant that is crossed"
    The SVGA video-device emulation processes guest-supplied data describing
    graphics operations. The boundary protected is **guest → host code
    execution**. CVE-2018-6974 is an out-of-bounds read rooted in missing
    validation of guest-supplied data in the SVGA device. While an OOB *read*
    primarily leaks adjacent host memory, in this device the mishandling of
    attacker-controlled sizes/offsets (public reporting also describes a
    heap-based overflow facet) lets a guest reach beyond intended buffers and,
    chained with the leaked layout, drive memory corruption sufficient for host
    code execution. The violated invariant is spatial memory safety on
    guest-controlled SVGA input.

Critical guest-to-host escape; reported June 2018, fixed Oct 2018 in
**VMSA-2018-0026** (not 0021).

## Walkthrough

High-level, from VMSA-2018-0026 and public disclosure:

1. The guest submits crafted SVGA device input whose size/offset fields are not
   properly validated.
2. The emulator reads out of bounds, exposing adjacent host memory (defeating
   ASLR / locating objects).
3. Leveraging that information together with the corruption surface, the
   attacker drives a write/control primitive in the host process and achieves
   code execution (guest escape).

## Detection

- `vmware.log` SVGA errors and `vmware-vmx` crashes/backtraces for a guest.
- Host memory-safety telemetry (OOB-read detection in instrumented builds,
  crash signatures in SVGA code paths).
- EDR flagging anomalous VMX-process activity after 3D/SVGA operations.

## Mitigation

- Apply VMSA-2018-0026 (ESXi 6.0/6.5/6.7 patches, Workstation 14.1.3, Fusion
  10.1.3).
- Disable 3D acceleration / minimize SVGA surface for untrusted guests.
- Keep host ASLR/DEP and allocator hardening enabled to blunt the leak→corrupt
  chain.

## References

- [VMSA-2018-0026 (VMware advisory)](https://www.vmware.com/security/advisories/VMSA-2018-0026.html)
- [Rapid7: CVE-2018-6974 (Workstation)](https://www.rapid7.com/db/vulnerabilities/vmsa-2018-0026-cve-2018-6974-workstation/)
- [NVD: CVE-2018-6974](https://nvd.nist.gov/vuln/detail/CVE-2018-6974)
