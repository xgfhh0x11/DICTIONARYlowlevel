# VMware vmxnet3 integer overflow host code execution

> A guest-triggerable integer overflow (CVE-2025-41236) in VMware's emulated vmxnet3 paravirtual NIC: a guest admin drives the device so a size computation wraps, producing an out-of-bounds write in the host VMX process and code execution on the host. Reported at Pwn2Own Berlin 2025.

## Mechanism

!!! note
    vmxnet3 is VMware's paravirtual network adapter. The guest driver and the host
    device backend (in the `vmware-vmx` / VMX process) share descriptor rings and
    length fields in guest-readable/writable memory. The isolation invariant is
    that the host backend must treat every guest-supplied length/count as
    untrusted and validate it *before* using it in allocation or copy arithmetic.
    CVE-2025-41236 is an **integer-overflow (CWE-190 leading to CWE-787)**: a
    guest-controlled value participates in a size computation that wraps around to
    a small (or otherwise wrong) value, so a buffer is under-sized while the copy
    uses the original large intent — an out-of-bounds write into host memory. The
    boundary crossed is **guest → host**: the overflow executes in the host VMX
    process context, so on Workstation/Fusion it can mean code execution on the
    host machine.

This is the same untrusted-length class as the
[VMware VMCI integer underflow OOB write](vmware-vmci-integer-underflow-out-of-bounds-write.md),
both fixed in VMSA-2025-0013 from Pwn2Own Berlin 2025.

## Walkthrough

Public, patched issue (VMSA-2025-0013). Conceptual path from the cited advisory —
no weaponized detail:

1. Inside a guest with a vmxnet3 adapter, obtain local administrator (driver-level
   control of the device).
2. Program the vmxnet3 descriptor rings / configuration with crafted
   length/count fields chosen so the host's size arithmetic overflows.
3. The host backend allocates or indexes based on the wrapped value, then writes
   guest-supplied data past the intended bounds in the VMX heap.
4. Standard host heap grooming turns the OOB write into control of a host object
   and ultimately host code execution.

Observable on a non-exploit attempt: `vmware-vmx` crash for that VM following
anomalous vmxnet3 ring programming.

!!! warning
    Historical/patched, conceptual only. CVSS 9.3 (Workstation/Fusion). No exploit
    geometry provided.

## Detection

- Host: `vmware-vmx` crashes tied to a specific guest's NIC activity;
  EDR on the host process for anomalous faults.
- Inventory: enumerate VMs configured with vmxnet3 to scope exposure.

## Mitigation

- Apply VMSA-2025-0013 fixes (e.g. Workstation 17.6.4, Fusion 13.6.4, and the
  corresponding ESXi builds). No workaround other than patching.
- Where feasible, use a different NIC model (e1000e) for untrusted guests, since
  only vmxnet3-configured VMs are exposed.
- Defense-in-depth: run device emulation sandboxed/least-privileged.

## References

- [Rapid7: VMSA-2025-0013 / CVE-2025-41236 (vmxnet3 integer-overflow)](https://www.rapid7.com/db/vulnerabilities/vmsa-2025-0013-cve-2025-41236-workstation/)
- [Broadcom VMSA-2025-0013 advisory](https://support.broadcom.com/web/ecx/support-content-notification/-/external/content/SecurityAdvisories/0/35877)
