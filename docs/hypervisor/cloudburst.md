# Cloudburst (VMware SVGA II framebuffer guest-to-host escape)

> A guest-to-host escape (CVE-2009-1244) presented as "Cloudburst" abusing VMware's emulated SVGA II display adapter so a guest can write into host (vmware-vmx) process memory and achieve host code execution.

## Mechanism

!!! note
    A type-2 hypervisor like VMware Workstation/ESX emulates legacy and paravirtual
    devices inside a host user-space process (`vmware-vmx`). The isolation invariant
    is that guest interactions with a virtual device — port I/O, MMIO, and shared
    framebuffer/FIFO memory — must be fully bounds-checked before the host code acts
    on them. The SVGA II virtual video adapter exposes a command FIFO and a
    framebuffer that the guest drives through register and memory writes. The
    Cloudburst class of bug is a device-emulation memory-safety failure: guest-
    controlled SVGA state (offsets/coordinates/lengths describing a region of the
    framebuffer or a FIFO command) is used by the host display-emulation code
    without sufficient validation, letting the guest direct a write outside the
    intended framebuffer region into adjacent host memory — an out-of-VM write that
    crosses the guest→host boundary.

This is the canonical "virtual GPU / display device" escape pattern that recurs in
later VMware SVGA 3D bugs (see
[VMware SVGA 3D guest-to-host](vmware-svga-3d-guest-to-host.md)) and in QEMU
virtio-gpu (see
[3D Red Pill virtio-gpu](3d-red-pill-virtio-gpu-virglrenderer-heap-overflow-guest-to.md)).

## Walkthrough

Public reference: CVE-2009-1244 and the Black Hat USA 2009 "Cloudburst"
presentation by K. Kortchinsky. Conceptual reproduction path (no weaponized
detail):

1. From the guest, program the SVGA II adapter through its I/O registers / MMIO to
   set up framebuffer geometry and submit FIFO commands.
2. Supply geometry/offset values that the host SVGA emulation uses to compute a
   destination within host memory backing the framebuffer.
3. Because the host trusts those guest-supplied bounds, a crafted region drives a
   write past the framebuffer allocation into adjacent host process memory.
4. The attacker shapes host memory (heap/function-pointer state in `vmware-vmx`) so
   the out-of-bounds write yields control-flow hijack in the host process.

Expected observable: corruption of `vmware-vmx` memory following anomalous SVGA
FIFO/framebuffer programming from the guest; on a non-exploit attempt, a host-side
crash.

!!! warning
    This is a historical, patched issue documented for the bug *class*. The entry is
    conceptual and does not provide exploit geometry or a host memory layout.

## Detection

- Host side: `vmware-vmx` crashes or aborts correlated with unusual SVGA register /
  FIFO activity from a guest; monitoring of guest framebuffer geometry against the
  allocated framebuffer size.
- Guest-integrity side: a guest that programs out-of-range SVGA geometry is
  anomalous for normal display drivers.

## Mitigation

- Apply the VMware security advisory that fixes CVE-2009-1244 (patched VMware
  product versions).
- Where 3D/advanced SVGA acceleration is not required, disable it to shrink the
  display-device attack surface.
- Defense-in-depth: run the device-emulation process with reduced privileges and
  sandboxing so a host-process compromise does not equal full host control.

## References

- CVE-2009-1244 (NVD/MITRE). (not fetched in this environment)
- K. Kortchinsky, "Cloudburst: Hacking 3D (and Breaking Out of VMware)",
  Black Hat USA 2009. (not fetched in this environment)
- VMware Security Advisory covering CVE-2009-1244. (not fetched in this environment)
