# VMware SVGA uninitialized stack memory Pwn2Own (CVE-2017-4903)

> Use of an uninitialized stack structure in the SVGA device leaks/relies on stale stack data and can let a guest execute code on the host.

## Mechanism

!!! note "The invariant that is crossed"
    The SVGA device emulation declares structures on the host stack and is
    expected to fully initialize them before use. The boundary protected is
    **guest → host confidentiality / code execution**. CVE-2017-4903 is an
    uninitialized-stack-memory bug: a stack structure in the SVGA path is left
    partially uninitialized, so it carries stale values left by previous stack
    frames. Those stale values (pointers, lengths) then steer device logic. An
    attacker who can shape what was previously on the stack controls the
    "leftover" contents, turning the uninitialized read into an information leak
    and/or a corruption primitive that, in the Pwn2Own chain, reached host code
    execution. The violated invariant is initialization safety of host stack data
    influenced by guest-controlled flow.

Demonstrated at Pwn2Own 2017 (CanSecWest) by 360 Security; fixed in
VMSA-2017-0006. ZDI documented this class in "VMware Exploitation through
Uninitialized Buffers."

## Walkthrough

High-level, from VMSA-2017-0006 and ZDI's public analysis:

1. The guest first drives operations that leave attacker-favorable values on the
   host stack.
2. A subsequent SVGA call uses a structure that was not fully initialized,
   consuming those stale values.
3. The resulting leak/corruption is escalated (in the public chain) to host code
   execution.

See `../primitive/use-of-uninitialized-variable.md`; exploit specifics omitted.

## Detection

- `vmware.log` / host crash dumps for `vmware-vmx` faults in SVGA code.
- Compiler/instrumentation builds (e.g. stack-init sanitizers) flagging
  uninitialized reads in device emulation.
- EDR flagging anomalous VMX-process behavior after SVGA operations.

## Mitigation

- Apply VMSA-2017-0006 (ESXi 5.5/6.0/6.5 patches, Workstation 12.5.5, Fusion
  8.5.6).
- Compiler-level defenses: automatic stack-variable initialization
  (`-ftrivial-auto-var-init`, InitAll) eliminates the stale-data root cause.
- Minimize 3D/SVGA exposure to untrusted guests.

## References

- [VMSA-2017-0006 (Rapid7 mirror, CVE-2017-4903)](https://www.rapid7.com/db/vulnerabilities/vmsa-2017-0006-cve-2017-4903-fusion/)
- [ZDI: VMware Exploitation through Uninitialized Buffers](https://www.thezdi.com/blog/2018/3/1/vmware-exploitation-through-uninitialized-buffers)
