# VMware VMCI integer underflow out-of-bounds write (VMX escape)

> A guest-triggerable integer underflow (CVE-2025-41237) in VMware's Virtual Machine Communication Interface: a wrapped size value drives an out-of-bounds write in the host VMX process, giving code execution as VMX (and, on Workstation/Fusion, on the host). Reported at Pwn2Own Berlin 2025.

## Mechanism

!!! note
    VMCI is VMware's datagram/queue-pair channel between guest and host (and
    between VMs). Its host backend lives in the VMX process and parses
    guest-supplied descriptors and sizes. The invariant: any length derived from
    guest input must stay within the buffer it indexes. CVE-2025-41237 is an
    **integer underflow (CWE-191) producing an out-of-bounds write (CWE-787)**: a
    subtraction on a guest-controlled length underflows below zero and wraps to a
    huge unsigned value, which is then used as a copy/offset bound. The result is
    a write outside the intended allocation in host memory. The boundary crossed
    is **guest → host VMX**: on ESXi the impact is contained to the per-VM VMX
    sandbox; on Workstation/Fusion it can reach code execution on the host OS.

Sibling integer-arithmetic device bug to the
[vmxnet3 integer overflow](vmware-vmxnet3-integer-overflow-host-code-execution.md);
both shipped in VMSA-2025-0013.

## Walkthrough

Public, patched issue (VMSA-2025-0013). Conceptual path from the cited advisory:

1. From a guest with local admin, open a VMCI endpoint and issue operations whose
   length field is chosen to make a host-side subtraction underflow.
2. The host backend computes a wrapped (very large) size and uses it as a bound.
3. Guest-controlled data is written past the target host buffer (OOB write).
4. Heap shaping in the VMX process converts the OOB write into a controlled
   corruption and host/VMX code execution.

Observable: VMX crash for the affected VM on a failed attempt.

!!! warning
    Patched/historical, conceptual only. CVSS 9.3 (Workstation/Fusion), 8.4
    (ESXi). No exploit primitives provided.

## Detection

- Host: `vmware-vmx` faults correlated with a guest's VMCI traffic.
- Telemetry: anomalous VMCI datagram sizes / endpoint usage per VM.

## Mitigation

- Apply VMSA-2025-0013 fixes (ESXi 8.0 `ESXi80U3f-24784735`, ESXi 7.0
  `ESXi70U3w-24784741`, Workstation 17.6.4, Fusion 13.6.4). No workaround.
- On ESXi, the VMX sandbox limits blast radius; keep VMs least-privileged and
  device emulation sandboxed.

## References

- [Rapid7: VMSA-2025-0013 / CVE-2025-41237 (VMCI integer-underflow)](https://www.rapid7.com/db/vulnerabilities/vmsa-2025-0013-cve-2025-41237-workstation/)
- [GitHub Advisory GHSA-6hwj-h56x-jhh3 (CVE-2025-41237)](https://github.com/advisories/GHSA-6hwj-h56x-jhh3)
