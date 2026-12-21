# VMware UHCI USB UAF guest-to-host RCE (CVE-2024-22253)

> A use-after-free in the UHCI USB controller lets a privileged guest execute code as the host VMX process (guest-to-host escape).

## Mechanism

!!! note "The invariant that is crossed"
    The emulated UHCI USB controller tracks host-side objects for in-flight USB
    transfers. The boundary protected is **guest → host (VMX) code execution**.
    CVE-2024-22253 is a use-after-free: a UHCI transfer/endpoint object is freed
    while the emulator still holds and later dereferences a reference to it. By
    grooming the host heap so the freed slot is reclaimed with attacker-influenced
    data, the dangling reference becomes a controlled corruption primitive in the
    VMX process and is escalated to code execution. On ESXi the result is
    contained within the VMX sandbox; on Workstation/Fusion it is code execution
    on the host machine. The violated invariant is temporal memory safety on
    host-side USB objects.

Critical (CVSS 9.3). Requires local administrative privileges in the guest. Fixed
in VMSA-2024-0006.

## Walkthrough

High-level, from VMSA-2024-0006:

1. From an admin-privileged guest, drive UHCI operations so a transfer/endpoint
   object is freed while a reference remains live.
2. Groom the host heap to reclaim the freed allocation with controlled contents.
3. Trigger the stale dereference; the dangling reference yields a corruption
   primitive in the VMX process.
4. Escalate to control flow / code execution (sandbox-confined on ESXi; full
   host code execution on Workstation/Fusion).

See `../primitive/use-after-free.md`; exploit specifics omitted.

## Detection

- `vmware.log` USB/UHCI errors and `vmware-vmx` crashes/backtraces for a guest.
- Host heap-hardening telemetry (poison/quarantine) around UHCI object lifetimes.
- EDR flagging anomalous child processes / memory operations from `vmware-vmx`;
  correlate with a prior UHCI info leak (CVE-2024-22255) used as the leak stage.

## Mitigation

- Apply VMSA-2024-0006 (ESXi 7.0/8.0, Workstation 17.x, Fusion 13.x).
- Remove virtual USB controllers from untrusted VMs to drop the surface.
- Keep host allocator hardening and exploit mitigations enabled.

## References

- [VMSA-2024-0006 (VMware advisory)](https://www.vmware.com/security/advisories/VMSA-2024-0006.html)
- [Rapid7: CVE-2024-22253](https://www.rapid7.com/db/vulnerabilities/vmsa-2024-0006-cve-2024-22253/)
- [Tenable: VMSA-2024-0006 (Nessus 191711)](https://www.tenable.com/plugins/nessus/191711)
