# VMware SVGA device use-after-free guest-to-host RCE (CVE-2020-3962)

> A use-after-free in the SVGA virtual graphics device lets a 3D-enabled guest execute code on the host (critical guest escape).

## Mechanism

!!! note "The invariant that is crossed"
    The SVGA device is VMware's virtual GPU; with 3D acceleration the host VMX
    process manages a rich set of guest-controlled graphics objects. The boundary
    protected is **guest → host (VMX process) code execution**. CVE-2020-3962 is
    a use-after-free: a graphics-related object is freed while a reference to it
    remains reachable, and a later SVGA operation dereferences the dangling
    pointer. By grooming the host heap so the freed slot is reclaimed by
    attacker-influenced data, the stale pointer becomes a controlled
    read/write/call primitive in the VMX process — i.e., host code execution. The
    violated invariant is temporal memory safety on host-side device objects.

Rated Critical (CVSS 9.3). Reported by Corentin Bayet and Bruno Pujos
(Synacktiv) at Pwn2Own 2020 via ZDI.

## Walkthrough

High-level, from VMSA-2020-0015 and Pwn2Own 2020 reporting:

1. With 3D graphics enabled, the guest drives the SVGA interface so a device
   object is freed while still referenced.
2. The attacker grooms the host heap to reclaim the freed allocation with
   controlled contents.
3. A follow-up SVGA command dereferences the dangling reference, turning it into
   a corruption primitive in the VMX process.
4. That primitive is escalated to control flow / arbitrary code execution on the
   host (guest-to-host escape).

The generic shape is the UAF primitive (`../primitive/use-after-free.md`);
exploit specifics are omitted.

## Detection

- `vmware.log` SVGA/3D errors and `vmware-vmx` crashes/backtraces for a guest.
- Host EDR flagging anomalous child processes or memory operations from
  `vmware-vmx`.
- Heap-hardening / allocator telemetry (poison, quarantine) hits around SVGA
  object lifetimes.
- Bursts of SVGA object create/destroy operations consistent with heap grooming.

## Mitigation

- Apply VMSA-2020-0015 patches (ESXi 6.5/6.7/7.0, Workstation 15.5.5, Fusion
  11.5.5).
- Workaround: disable 3D acceleration (VM > Settings > Display > uncheck
  "Accelerate 3D graphics").
- Do not enable 3D acceleration for untrusted guests; pair with host exploit
  mitigations (`../mitigation/data-execution-prevention.md`,
  `../mitigation/address-space-layout-randomization.md`).

## References

- [VMSA-2020-0015 (VMware advisory)](https://www.vmware.com/security/advisories/VMSA-2020-0015.1.html)
- [BleepingComputer: VMware fixes critical Workstation/Fusion flaw](https://www.bleepingcomputer.com/news/security/vmware-fixes-critical-vulnerability-in-workstation-and-fusion/)
- [xairy/vmware-exploitation (link collection)](https://github.com/xairy/vmware-exploitation)
