# VMware XHCI USB use-after-free (CVE-2021-22040)

> A use-after-free in VMware's emulated XHCI (USB 3.x) controller that a guest with local admin can drive to execute code as the host `vmware-vmx` process (VMSA-2022-0004, Tianfu Cup 2021).

## Mechanism

!!! note
    VMware emulates the XHCI (USB 3.x) host controller inside the per-VM host
    `vmware-vmx` process. The guest programs the controller via MMIO registers and
    builds USB transfer/command/event ring structures and device/slot context
    objects in guest memory; the host backend maintains matching host-side state
    (slot and endpoint objects, transfer buffers) tied to a guest-driven device
    lifecycle (attach, enable slot, configure endpoint, disable/reset).

    The violated invariant is **temporal safety of host objects**: a host-side
    object is freed on one guest-triggered path while a stale pointer to it
    remains usable on another path and is later dereferenced. Because the guest
    chooses the sequence and timing of those lifecycle events, it can engineer a
    dangling reference and force the host to dereference freed memory — a
    [use-after-free](../primitive/use-after-free.md). The freed slot can then be
    reoccupied by an attacker-influenced object.

Same emulated-USB device-backend family as CVE-2020-4004 (the prior year's XHCI
UAF) and CVE-2024-22252, and conceptually adjacent to the
[UHCI controller bug](vmware-uhci-usb-controller-bug.md).

## Walkthrough

Conceptual reproduction from the public advisory (VMSA-2022-0004). No offsets,
struct fields, gadget chains, or exploit are provided.

1. In the guest, drive the virtual XHCI controller through normal device-attach
   and slot/endpoint setup so the host backend allocates its tracking objects.
2. Invoke a teardown/disable/reset path that frees one of those host objects
   while another code path still retains a reference.
3. Sequence guest operations so the dangling reference is used after the free.
4. Reoccupy the freed allocation (heap grooming) with attacker-influenced data,
   then steer the stale dereference toward host code execution as `vmware-vmx`.

!!! warning
    Patched / historical. On ESXi the impact is confined to the VMX sandbox; on
    Workstation/Fusion it may reach host code execution. Documented here for the
    bug class only — no weaponized primitive or layout.

## Detection

- Host: `vmware-vmx` crashes (segfault/abort) correlated with a single guest's
  USB 3.x / XHCI activity; repeated per-VM VMX restarts are a strong signal.
- Telemetry: unusual bursts of XHCI slot enable/disable or device reset
  sequences from a VM with no real USB workload.
- EDR/host logs: collect and triage `vmware-vmx` core dumps; flag faulting
  accesses consistent with dereferencing a freed object.

## Mitigation

- Patch per **VMSA-2022-0004**: Workstation 16.2.1, Fusion 12.2.1, and ESXi
  (e.g. ESXi 7.0 U3c / ESXi70U3c-19193900 and the corresponding 6.7 / 6.5
  patch builds). Several USB-related CVEs were fixed together; apply the full
  advisory.
- Hardening: remove the virtual XHCI / USB controller from VMs that do not need
  USB to shrink the reachable surface.

## References

- [VMSA-2022-0004 (Broadcom advisory)](https://support.broadcom.com/web/ecx/support-content-notification/-/external/content/SecurityAdvisories/0/23619)
- [Rapid7: VMSA-2022-0004 / CVE-2021-22040 (Workstation)](https://www.rapid7.com/db/vulnerabilities/vmsa-2022-0004-cve-2021-22040-workstation/)
- [GitHub Advisory GHSA-4pf4-vf9p-vxx6 (CVE-2021-22040)](https://github.com/advisories/GHSA-4pf4-vf9p-vxx6)
- [Tenable plugin 158494: VMSA-2022-0004](https://www.tenable.com/plugins/nessus/158494)
