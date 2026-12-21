# VMware ESXi VMX out-of-bounds write sandbox escape (CVE-2024-22254)

> An out-of-bounds write reachable from within the `vmx` (VMX) process lets an attacker who already holds VMX-process privileges escape the device-emulation sandbox on VMware ESXi (VMSA-2024-0006, CVSS 7.9).

## Mechanism

!!! note
    On ESXi the per-VM `vmx` worldlet runs device emulation inside a confined
    sandbox so that a compromise of that process does not automatically equal full
    host/VMkernel control. The isolation invariant is that even an attacker who has
    achieved code or data control *inside* `vmx` must still be contained by the
    sandbox boundary. CVE-2024-22254 is an out-of-bounds write (CWE-787) reachable
    from VMX-process context: a length/index used by an in-`vmx` operation is not
    correctly bounded, so a write lands outside its intended buffer. Because the
    CVSS scope is "Changed," that write reaches state outside the sandbox's
    intended confinement, escalating from "code in the constrained `vmx`" to
    "escape of the sandbox." It is the privilege-boundary step that follows an
    initial guest→`vmx` foothold rather than the initial foothold itself.

This is the "post-foothold containment break" pattern; compare
[VMware ESXi VMX privilege escalation](vmware-esxi-vmx-privilege-escalation.md)
and the kernel-write-driven escape in
[VMware ESXi arbitrary kernel write sandbox escape](vmware-esxi-arbitrary-kernel-write-sandbox-escape.md).
The primitive itself is a plain [out-of-bounds write](../primitive/out-of-bounds-write.md).

## Walkthrough

Public reference: VMSA-2024-0006 / CVE-2024-22254 (published March 2024).
Conceptual, non-weaponized path:

??? example "High-level conceptual steps"
    1. Assume the attacker already has privileges within the `vmx` process — for
       example via a prior guest→host device-emulation bug giving control of `vmx`
       state.
    2. Reach the vulnerable code path where a length or index is used to address a
       buffer without an adequate bounds check.
    3. Drive that path so the write lands outside the intended buffer, into memory
       that the sandbox was meant to keep off-limits.
    4. Use the controlled out-of-bounds write to corrupt sandbox-confinement state,
       escalating from constrained `vmx` execution to a sandbox escape and broader
       host access.

!!! warning
    Patched issue documented for the bug *class*. The advisory notes the
    individual ESXi issues are "Important," but **combining** them reaches
    "Critical" — this bug is most dangerous as the escape stage of a chain. No
    offsets, target structures, or PoC are provided.

## Detection

- Host telemetry: `vmx` worldlet panics, aborts, and core dumps; `vmkernel.log`
  entries showing a `vmx` world faulting or being terminated by integrity checks.
- Sandbox-boundary anomalies: `vmx` attempting accesses outside its expected
  memory/resource envelope, surfaced by ESXi sandbox/seccomp-style enforcement
  logs.
- Chained-attack awareness: an OOB-write sandbox escape is typically the *second*
  stage after a device-emulation foothold (USB/SVGA/storage/etc.). Correlate a
  prior guest-to-`vmx` corruption signal with a subsequent `vmx` sandbox
  violation on the same VM. While CVE-2024-22254 itself is not the 2025 in-the-
  wild chain, the same escape *pattern* recurs in CVE-2025-22225, which was
  exploited in the wild — making sandbox-violation telemetry an important IOC
  source.

## Mitigation

- Patch per VMSA-2024-0006: apply the fixed ESXi 7.0 / 8.0 builds listed in the
  advisory Response Matrix (and corresponding Workstation 17.x / Fusion 13.x
  fixes for those products).
- Hardening: reduce device-emulation attack surface that grants an initial `vmx`
  foothold (e.g., remove unneeded USB/legacy controllers); restrict VM-admin
  access.
- Defense-in-depth: keep `vmx` sandbox confinement enabled and monitored so the
  containment break is detected even if the initial foothold succeeds; segment the
  ESXi management network to limit blast radius of a successful escape.

## References

- [VMSA-2024-0006 (Broadcom support portal)](https://support.broadcom.com/web/ecx/support-content-notification/-/external/content/SecurityAdvisories/0/24266)
- [GitHub Advisory GHSA-mw76-72hw-4357 (CVE-2024-22254)](https://github.com/advisories/GHSA-mw76-72hw-4357)
- [Rapid7: VMSA-2024-0006 CVE-2024-22254 out-of-bounds write](https://www.rapid7.com/db/vulnerabilities/vmsa-2024-0006-cve-2024-22254/)
