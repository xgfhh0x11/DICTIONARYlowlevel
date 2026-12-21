# VMware EHCI USB heap overflow (CVE-2020-3967)

> Guest-controlled USB 2.0 (EHCI) transfer descriptors drive an out-of-bounds heap write in the VMware VMX userworld, enabling guest-to-host code execution.

## Mechanism

!!! note "Bug class: heap out-of-bounds write from attacker-controlled transfer length"
    The VMware EHCI (Enhanced Host Controller Interface) emulates a USB 2.0
    controller for the guest. The guest programs DMA-style data structures in
    its own physical memory — a periodic/asynchronous schedule of **Queue Heads
    (QH)** and **Queue Element Transfer Descriptors (qTD)** — and the host VMX
    process walks them to emulate USB transfers.

    Each qTD carries a transfer size and buffer pointers that are **fully
    controlled by the guest**. The security boundary is crossed when the
    emulator uses one of those guest-supplied length/offset fields to size or
    index a copy into a host-side heap buffer without fully clamping it against
    the buffer's real capacity. Because the guest owns the descriptor, it can
    request a transfer larger than the destination allocation, producing a
    **CWE-787 out-of-bounds write** into adjacent VMX heap objects.

    Conceptually the invariant being violated is: *bytes copied into a host
    buffer must never exceed that buffer's allocated size, regardless of what
    the guest descriptor claims.* Corrupting adjacent heap metadata or function
    pointers is the path toward host code execution, though VMware notes
    additional conditions outside the attacker's control are required, which is
    why the practical CVSS is constrained.

## Walkthrough

This is a high-level reconstruction from the public VMSA-2020-0015 / ZDI-20-784
material. No offsets, gadgets, or working exploit are given.

1. The guest enables the virtual EHCI controller and builds a USB transfer
   schedule (QH + qTD chain) in guest physical memory.
2. The guest crafts a qTD whose declared transfer length exceeds the size of
   the host buffer the emulator will stage the transfer into.
3. The guest rings the controller (writes the operational registers) so the
   VMX EHCI emulation processes the schedule.
4. The emulator copies guest data using the inflated length, writing past the
   end of a host heap allocation.

??? example "Conceptual descriptor shape (illustrative, not exploit values)"
    ```text
    qTD {
        next_qtd
        token { status, PID(IN/OUT), total_bytes = <attacker-large> , ... }
        buffer_ptr[0..4]   // guest physical addresses
    }
    ```
    The load-bearing detail is only that `total_bytes` is guest-controlled and
    that the emulator trusts it when staging the copy.

!!! warning
    Treat the controller as fully hostile input. Any guest-reachable USB device
    model (EHCI/UHCI/xHCI) parses richly structured, attacker-authored data
    structures directly in the host process address space.

## Detection

- **VMX worldlet crashes / core dumps**: an OOB write typically corrupts the
  host heap and crashes the `vmx` process. Look for `vmware.log` entries showing
  a VMX panic, `Backtrace`, `CoreDump`, or `MonitorPanic` correlated with the
  guest's USB activity.
- **ESXi vmkernel logs**: unexpected userworld (`vmx`) termination, ZDUMP/core
  generation, or `Failed to power on`/restart loops for a single VM.
- **EDR / host telemetry**: repeated abnormal exits of the per-VM `vmx`
  process; new core dump files appearing under the VM directory.
- **Guest-side anomaly**: a VM that programs the virtual EHCI controller with
  oversized transfer descriptors or repeatedly resets/rings the controller is
  suspicious, especially on guests with no legitimate USB pass-through need.

## Mitigation

- **Patch** to the fixed builds from VMSA-2020-0015:
  - ESXi 6.5: `ESXi650-202005401-SG`
  - ESXi 6.7: `ESXi670-202004101-SG`
  - ESXi 7.0: `ESXi_7.0.0-1.20.16321839`
  - Workstation 15.x: **15.5.5**
  - Fusion 11.x: **11.5.5**
- **Reduce attack surface**: remove unused virtual USB controllers from VMs.
  If a guest does not need USB, do not present a USB 2.0/EHCI (or xHCI)
  controller in the VMX configuration.
- **Defense in depth**: keep the host on a hardened, patched hypervisor build;
  rely on the VMX userworld sandbox/seccomp confinement and heap hardening that
  ship with current ESXi/Workstation to contain corruption.

## References

- [VMSA-2020-0015 (VMware/Broadcom advisory)](https://support.broadcom.com/web/ecx/support-content-notification/-/external/content/SecurityAdvisories/0/23581)
- [VMSA-2020-0015 (vmware.com mirror)](https://www.vmware.com/security/advisories/VMSA-2020-0015.1.html)
- [NVD: CVE-2020-3967](https://nvd.nist.gov/vuln/detail/CVE-2020-3967)
