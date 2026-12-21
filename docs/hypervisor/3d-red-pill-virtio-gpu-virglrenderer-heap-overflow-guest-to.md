# 3D Red Pill: virtio-gpu / virglrenderer heap overflow guest-to-host escape

> A guest-to-host escape class (CVE-2019-18389 and sibling virglrenderer CVEs) where a guest drives QEMU's paravirtual virtio-gpu 3D device and the host-side virglrenderer library mishandles guest-supplied GL/3D command data, overflowing a host heap buffer.

## Mechanism

!!! note
    virtio-gpu is a paravirtualized GPU: the guest's DRM driver submits command
    buffers (2D and, when 3D/virgl is enabled, OpenGL-style 3D commands) into virtio
    rings. QEMU dequeues them and, for 3D, hands the command stream to the
    **virglrenderer** library running in the host QEMU process, which translates
    guest "VIRGL" commands into host OpenGL. The isolation invariant is that every
    guest-supplied size, offset, index, and resource handle must be validated by
    virglrenderer before it indexes or copies host buffers. The bug class is a
    host-side memory-safety failure in that parsing/translation: guest-controlled
    lengths or element counts in a 3D command (e.g. transfer/copy or resource
    descriptors) are used to size or index a host heap allocation without adequate
    bounds checking, producing an out-of-bounds write in the QEMU process — i.e. a
    guest→host corruption primitive.

This generalizes the [Cloudburst](cloudburst.md) "virtual GPU" escape to the open-
source QEMU/virglrenderer stack and is the same shape as later virtio-gpu issues
(see [QEMU virtio-gpu integer-overflow leak chain](qemu-virtio-gpu-integer-overflow-leak-chain.md)).

## Walkthrough

Public reference: CVE-2019-18389 (and the related virglrenderer CVE cluster) and the
upstream virglrenderer fixes. Conceptual reproduction path (no weaponized detail):

1. In the guest, open the virtio-gpu DRM device (`/dev/dri/...`) with 3D/virgl
   enabled on the host (QEMU `virtio-gpu` with `virgl=on`, `gl=on`).
2. Create 3D resources and submit a crafted VIRGL command buffer whose embedded
   size/count/offset fields exceed the bounds of the host buffer the renderer will
   use for them.
3. virglrenderer processes the command and performs a copy/index using the
   attacker's fields, writing past a host heap allocation.
4. With heap grooming in the QEMU process, the overflow is shaped toward
   control-flow or further primitives, escaping to the host.

Expected observable: QEMU/virglrenderer heap corruption (ASan abort or crash) after
anomalous 3D command submission; on a benign system, valid drivers never emit such
out-of-range fields.

!!! warning
    Historical, fixed bug class documented conceptually. No exploit-specific offsets,
    function internals, or heap layout are provided.

## Detection

- Host side: QEMU crashes / AddressSanitizer reports in virglrenderer; sudden
  high-volume or malformed virtio-gpu 3D command traffic from a guest.
- Fuzzing virglrenderer with guest-shaped command streams surfaces this class
  pre-deployment.

## Mitigation

- Update virglrenderer to the fixed version that adds the missing bounds checks;
  apply distro QEMU/virglrenderer security updates.
- Where 3D acceleration is unnecessary, disable virgl/3D (`virgl=off` / `gl=off`)
  so the renderer attack surface is not reachable from the guest.
- Sandbox the QEMU process (seccomp, reduced privileges, separate device process)
  so renderer compromise does not yield full host control.

## References

- CVE-2019-18389 and related virglrenderer CVEs (NVD/MITRE, Red Hat Bugzilla).
  (not fetched in this environment)
- Upstream virglrenderer commit history / advisories. (not fetched in this environment)
