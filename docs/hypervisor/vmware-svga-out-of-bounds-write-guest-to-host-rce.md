# VMware SVGA out-of-bounds write guest-to-host RCE (CVE-2017-4924)

> An out-of-bounds write in the SVGA/shader implementation lets a low-privileged guest write past a buffer and execute code on the host.

## Mechanism

!!! note "The invariant that is crossed"
    The SVGA device's shader implementation writes host-side buffers based on
    guest-supplied data. The boundary protected is **guest → host code
    execution**. CVE-2017-4924 is an out-of-bounds *write*: lack of proper
    validation of user-supplied data lets the emulator write past the end of an
    allocated buffer. An attacker who can run low-privileged code in the guest
    supplies values that steer that write to corrupt adjacent host memory —
    pointers, function tables, or heap metadata — which is escalated to control
    flow and code execution on the host. The violated invariant is spatial write
    safety in the host process.

Reported by Nico Golde and Ralf-Philipp Weinmann (Comsecuris) via ZDI; fixed in
VMSA-2017-0015 (Sep 2017).

## Walkthrough

High-level, from VMSA-2017-0015 and public disclosure:

1. From low-privileged guest code, drive the SVGA shader path with crafted
   parameters.
2. The emulator writes past the allocated buffer (OOB write) into adjacent host
   memory.
3. Controlling the overwritten target converts the write into a control-flow
   primitive, escalated to host code execution (guest escape).

See `../primitive/out-of-bounds-write.md`; exploit specifics omitted.

## Detection

- `vmware.log` and host crash dumps showing `vmware-vmx` aborts in SVGA/shader
  code.
- Host heap/stack corruption telemetry and control-flow-integrity violations.
- EDR flagging anomalous VMX-process execution after shader/SVGA activity.

## Mitigation

- Apply VMSA-2017-0015 (ESXi 6.5 patch, Workstation 12.5.7, Fusion 8.5.8).
- Disable / minimize 3D and SVGA features for untrusted guests.
- Keep host CFG/DEP/ASLR and allocator hardening enabled.

## References

- [VMSA-2017-0015 (Rapid7 mirror)](https://www.rapid7.com/db/vulnerabilities/vmsa-2017-0015-cve-2017-4924/)
- [SecurityWeek: VMware patches critical SVGA code-execution flaw](https://www.securityweek.com/vmware-patches-critical-svga-code-execution-flaw/)
