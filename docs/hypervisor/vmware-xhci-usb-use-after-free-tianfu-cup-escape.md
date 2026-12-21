# VMware XHCI USB use-after-free Tianfu Cup escape (CVE-2020-4004)

> A critical use-after-free in VMware's emulated XHCI (USB 3.x) controller, demonstrated at Tianfu Cup 2020, letting a guest run code as the host `vmware-vmx` process (VMSA-2020-0026).

## Mechanism

!!! note
    VMware's XHCI (USB 3.x) host controller is emulated inside the per-VM host
    `vmware-vmx` process. The guest configures the controller through MMIO and
    builds ring data structures and device/slot context objects in guest memory;
    the host backend tracks corresponding slot/endpoint objects and transfer
    buffers whose lifetime follows a guest-driven device lifecycle (attach,
    enable slot, configure endpoint, disable / reset / detach).

    The violated invariant is **object-lifetime safety on the host**: a
    host-side object is freed by one guest-triggered transition while a pointer
    to it remains reachable on another and is dereferenced afterward. Since the
    guest controls the ordering and timing of these transitions, it can produce
    a dangling reference and force a post-free dereference — a
    [use-after-free](../primitive/use-after-free.md). Controlling what reoccupies the
    freed chunk converts the bug into attacker-influenced host behavior.

This is the earliest of VMware's publicly disclosed XHCI UAFs (followed by
CVE-2021-22040 and CVE-2024-22252) and shares the emulated-USB device-backend
class with the [UHCI controller bug](vmware-uhci-usb-controller-bug.md).

## Walkthrough

Conceptual reproduction from the public advisory (VMSA-2020-0026). Reported at
the 2020 Tianfu Cup. No host offsets, struct fields, gadget chains, or exploit
are provided.

1. In the guest, drive the virtual XHCI controller through normal device-attach
   and slot/endpoint configuration so the host allocates its tracking objects.
2. Trigger a teardown / disable / reset path that frees one of those objects
   while a stale reference to it survives elsewhere.
3. Sequence guest operations so the stale reference is used after the free.
4. Reoccupy the freed allocation (heap grooming) with controlled data and steer
   the dangling dereference toward host code execution as `vmware-vmx`.

!!! warning
    Patched / historical. On ESXi the impact is contained in the VMX sandbox; on
    Workstation/Fusion it can reach the host OS. Documented for the bug class
    only — no weaponized layout or shellcode here. CVE-2020-4005 (a separate
    ESXi privilege-escalation bug in the same VMSA) was chained with this issue
    in the published research narrative.

## Detection

- Host: `vmware-vmx` crashes correlated with one guest's USB 3.x / XHCI
  activity; recurring per-VM VMX restarts indicate probable exploitation.
- Telemetry: anomalous XHCI slot enable/disable / device-reset bursts from a VM
  with no legitimate USB use.
- EDR/host logs: triage `vmware-vmx` core dumps for faults consistent with a
  freed-object dereference.

## Mitigation

- Patch per **VMSA-2020-0026**: Workstation 15.5.7, Fusion 11.5.7, and ESXi
  builds ESXi70U1b-17168206 (7.0), ESXi670-202011101-SG (6.7),
  ESXi650-202011301-SG (6.5); also VMware Cloud Foundation 4.1.0.1 / 3.10.1.2.
- Workaround from the advisory: **remove the XHCI (USB 3.x) controller** from
  affected virtual machines to mitigate exposure.

## References

- [VMSA-2020-0026 (Broadcom advisory)](https://support.broadcom.com/web/ecx/support-content-notification/-/external/content/SecurityAdvisories/0/23583)
- [Rapid7: VMSA-2020-0026 / CVE-2020-4004 (Workstation)](https://www.rapid7.com/db/vulnerabilities/vmsa-2020-0026-cve-2020-4004-workstation/)
- [Vulmon: CVE-2020-4004](https://vulmon.com/vulnerabilitydetails?qid=CVE-2020-4004)
