# VMware ESXi VMX privilege escalation (CVE-2020-4005)

> A flaw in how the ESXi VMX process manages certain system calls lets a foothold inside VMX escalate privilege on the host.

## Mechanism

!!! note "The invariant that is crossed"
    On ESXi the per-VM `vmx` worker runs inside a confined VMX sandbox under the
    VMkernel; the boundary being protected is **VMX-sandbox → host privilege**.
    CVE-2020-4005 is a flaw in the way certain system calls are *managed* between
    the sandboxed VMX process and the VMkernel. When an attacker already controls
    code execution inside the VMX process (for example, after a guest-to-host
    memory-corruption bug lands them in VMX), the mishandled syscall path lets
    them step outside the intended privilege of that process. The security boundary
    is crossed because the kernel trusts a syscall interaction that the
    compromised VMX context can manipulate.

VMware explicitly notes this is a **chained** primitive: it is not reachable from
an unprivileged guest on its own. It is the second link after an initial
code-execution-in-VMX bug (the advisory pairs it with the XHCI USB use-after-free,
CVE-2020-4004).

## Walkthrough

High-level, from the public VMSA-2020-0026 advisory and Pwn2Own coverage:

1. Obtain code execution inside the `vmx` process (out of scope here; in the
   public chain this came from a separate USB-controller use-after-free).
2. From that confined context, invoke the affected system-call path. Because the
   privilege transition is not validated as intended, the call grants
   capabilities beyond the VMX sandbox.
3. The result is elevation from "code in VMX" to a higher-privileged host
   context on the ESXi host.

No struct offsets or syscall details are reproduced here — only the logical
two-stage shape (escape-into-VMX, then escalate) documented publicly.

## Detection

- ESXi `hostd`/`vmx` logs and VMkernel logs showing `vmx` worker crashes,
  unexpected respawns, or core dumps (`/var/core`, `vmware.log` backtraces).
- Anomalous child processes or privileged actions originating from a `vmx`
  worker that should remain confined.
- Correlate with the *first-stage* signal (USB-controller anomalies) since this
  CVE is only useful when chained — a USB device-emulation crash followed by a
  privilege anomaly is the telltale sequence.
- EDR/host integrity tooling flagging unexpected VMkernel module or privilege
  state changes.

## Mitigation

- Apply VMSA-2020-0026 patches: ESXi 6.5/6.7/7.0 (Nov 2020 builds), and the
  corresponding VMware Cloud Foundation updates.
- Defense-in-depth: keep guest attack surface minimal — remove unused virtual
  USB controllers and devices so the first-stage bug needed to chain into this
  one is unavailable.
- Restrict who can run untrusted workloads on shared ESXi hosts; isolate
  multi-tenant clusters.

## References

- [VMSA-2020-0026 (VMware/Broadcom advisory)](https://www.vmware.com/security/advisories/VMSA-2020-0026.html)
- [Rapid7: VMX elevation-of-privilege (CVE-2020-4005)](https://www.rapid7.com/db/vulnerabilities/vmsa-2020-0026-cve-2020-4005/)
- [BleepingComputer: VMware fixes critical ESXi/Workstation vulnerability](https://www.bleepingcomputer.com/news/security/vmware-releases-fix-for-critical-esxi-workstation-vulnerability/)
