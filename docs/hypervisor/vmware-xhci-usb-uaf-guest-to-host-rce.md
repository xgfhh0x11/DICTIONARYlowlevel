# VMware XHCI USB UAF guest-to-host RCE (CVE-2024-22252)

> A use-after-free in VMware's emulated XHCI (USB 3.x) controller, reachable from a guest, that can let a malicious VM execute code as the host `vmware-vmx` process (VMSA-2024-0006, Tianfu Cup 2023).

## Mechanism

!!! note
    The XHCI (eXtensible Host Controller Interface, USB 3.x) controller is
    emulated entirely inside the per-VM host `vmware-vmx` process. The guest
    driver programs the controller by writing register/MMIO state and building
    ring data structures (command, transfer and event rings, plus device/slot
    context objects) in guest memory. The host backend allocates and tracks
    corresponding host-side objects (slot/endpoint state, transfer buffers) whose
    lifetime is supposed to follow the guest's device-attach / slot-enable /
    slot-disable lifecycle.

    The invariant violated is **object lifetime versus reference validity**: a
    host-side object is freed (e.g. on a teardown / disable / reset path) while a
    pointer to it is still reachable and later dereferenced. Because the guest
    drives the ordering and timing of those lifecycle transitions, it can force
    the host to dereference a dangling pointer — a classic
    [use-after-free](../primitive/use-after-free.md). Whoever controls what now occupies
    the freed allocation controls the subsequent dereference, turning a memory
    error into attacker-influenced host behavior.

This is the same emulated-USB device-backend class as the earlier XHCI UAFs
(CVE-2021-22040, CVE-2020-4004) and the related
[UHCI controller bug](vmware-uhci-usb-controller-bug.md): the host trusts a
guest-driven object lifecycle.

## Walkthrough

High-level, conceptual path from the public advisory (VMSA-2024-0006). No host
offsets, struct fields, gadget chains, or exploit are given here.

1. From inside the guest (with local admin in the VM), drive the virtual XHCI
   controller through its normal device-attach and slot/endpoint setup so the
   host backend allocates the corresponding controller objects.
2. Trigger a lifecycle transition (teardown / disable / reset) that frees a
   host-side object while another path still holds a reference to it.
3. Race or sequence guest operations so the dangling reference is dereferenced
   after the free — the use-after-free condition.
4. Influence what reoccupies the freed allocation (heap grooming) so the
   dangling dereference reads or writes attacker-influenced data, then pivot
   toward host code execution as `vmware-vmx`.

!!! warning
    Patched / historical. On ESXi the impact is contained within the VMX
    sandbox; on Workstation/Fusion it can reach code execution on the host OS.
    This entry documents the bug class for defenders — no weaponized primitive,
    layout, or shellcode is provided.

## Detection

- Host: unexpected `vmware-vmx` crashes (segfaults / abort) correlated in time
  with a specific guest's USB 3.x / XHCI activity — repeated crashes from one VM
  are a strong signal of attempted exploitation.
- Telemetry: anomalous, high-frequency XHCI slot enable/disable or device
  reset sequences from a guest that has no legitimate USB workload.
- EDR/host logs: crash dumps or core files for `vmware-vmx` whose faulting
  access pattern resembles a freed-object dereference; alert on repeated
  per-VM VMX restarts.

## Mitigation

- Patch per **VMSA-2024-0006**: Workstation 17.5.1, Fusion 13.5.1, ESXi 8.0
  (ESXi80U2sb-23305545) and ESXi 7.0 (ESXi70U3p-23307199).
- Hardening: remove the virtual XHCI / USB controller from VMs that do not need
  USB, reducing the reachable attack surface.
- On multi-tenant ESXi, keep hosts current since several USB CVEs were fixed
  together in this advisory cluster.

## References

- [VMSA-2024-0006 (Broadcom advisory)](https://support.broadcom.com/web/ecx/support-content-notification/-/external/content/SecurityAdvisories/0/24266)
- [Rapid7: VMSA-2024-0006 / CVE-2024-22252](https://www.rapid7.com/db/vulnerabilities/vmsa-2024-0006-cve-2024-22252/)
- [Tenable plugin 191711: VMSA-2024-0006](https://www.tenable.com/plugins/nessus/191711)
