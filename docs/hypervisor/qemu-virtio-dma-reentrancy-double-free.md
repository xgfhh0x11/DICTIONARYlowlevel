# QEMU virtio DMA reentrancy double-free (mem_reentrancy_guard bypass)

> CVE-2024-3446: virtio-gpu, virtio-serial-bus and virtio-crypto could be re-entered through a guest-programmed DMA write during their own bottom-half processing, double-freeing host objects because `mem_reentrancy_guard` did not cover the bottom-half (BH) path.

## Mechanism

!!! note
    QEMU maps a guest physical address into the host process with
    `address_space_map()`. When the descriptor points at **device MMIO** rather than
    plain RAM, that map (or a later access) re-enters the destination device's own
    read/write callback. To stop a device from recursively re-entering itself mid-
    operation, QEMU added the per-`MemoryRegion` `mem_reentrancy_guard.engaged_in_io`
    flag (the same invariant exploited by the e1000e and nvme DMA-reentrancy UAFs).
    The isolation invariant is: **while a device is processing one request, a guest-
    triggered DMA must not cause that device's handler to run again on overlapping
    state.** CVE-2024-3446 is a *gap* in that guard. virtio-gpu, virtio-serial-bus and
    virtio-crypto deferred work onto a `QEMUBH` (bottom half) created with the plain
    `qemu_bh_new_guarded()` keyed to the *bus*/transport, not the same guard object the
    device's I/O path used. A guest could arrange a DMA that re-enters the device's BH
    while a buffer/`VirtQueueElement` was already in flight, so the same host object
    was freed twice — a heap double-free reachable purely from a malicious guest,
    crossing the guest→host boundary.

## Walkthrough

Public, patched material from the upstream fix series *"hw/virtio: Protect from more
DMA re-entrancy bugs"* (Philippe Mathieu-Daudé, for QEMU 9.0). Conceptual path only:

1. Guest programs a virtqueue descriptor whose buffer address resolves to a
   **device MMIO region** (not RAM), so QEMU's DMA access re-enters a device handler.
2. The targeted virtio device (gpu / serial-bus / crypto) is mid-flight on a request
   and has scheduled its processing on a `QEMUBH`. Because that BH was guarded only at
   the transport level, the nested re-entry runs the handler again on shared state.
3. The handler frees a host object (e.g. a request/`VirtQueueElement`-associated
   allocation) that the outer, still-unwound invocation also frees — a **double free**
   on the QEMU host heap.

Representative fix shape (from the cited series): a new helper
`virtio_bh_new_guarded()` was introduced that takes a `DeviceState *` so the bottom
half shares the **device's** reentrancy guard rather than the bus guard, and the three
devices were switched from `qemu_bh_new_guarded()` to it:

```text
hw/virtio: Introduce virtio_bh_new_guarded() helper
hw/display/virtio-gpu:     Protect from DMA re-entrancy bugs
hw/char/virtio-serial-bus: Protect from DMA re-entrancy bugs
hw/virtio/virtio-crypto:   Protect from DMA re-entrancy bugs
```

??? example "Observable effect on an unpatched build"
    Under AddressSanitizer / glibc malloc hardening, the crash surfaces as a
    `double free or corruption` / ASan `attempting double-free` abort inside the
    affected virtio device's BH callback, triggered after the guest issues the
    MMIO-backed descriptor. On a benign guest, drivers never point descriptors at
    device MMIO, so this path is never exercised.

!!! warning
    Historical, fixed bug class (CVE-2024-3446, patched in QEMU 9.0 and backported
    by distros). No weaponized offsets, heap-grooming recipe, or end-to-end RCE chain
    is provided — only the disclosed structure of the double-free.

## Detection

- Host-side crash signatures: glibc `double free or corruption`, or ASan
  double-free reports, originating in a virtio device bottom-half
  (virtio-gpu / virtio-serial-bus / virtio-crypto) handler.
- Audit for virtio devices scheduling work via the unguarded `qemu_bh_new_guarded()`
  rather than the device-scoped `virtio_bh_new_guarded()`.
- Reentrancy/DMA fuzzing (descriptors pointed at device MMIO) reproduces this class
  pre-deployment; the same harness finds the related e1000e / nvme reentrancy bugs.

## Mitigation

- Update to QEMU 9.0+ or a distro build carrying the CVE-2024-3446 backport (the
  `virtio_bh_new_guarded()` device-scoped guard).
- Run QEMU unprivileged under libvirt with SELinux/sVirt sandboxing so a double-free
  in the QEMU process is contained rather than yielding host control.
- Where a device is unneeded, do not expose it to the guest (reduce the virtio
  attack surface).

## References

- [Red Hat Bugzilla 2274211 — CVE-2024-3446 QEMU virtio DMA reentrancy double free](https://bugzilla.redhat.com/show_bug.cgi?id=2274211)
- [Upstream patch series: "hw/virtio: Protect from more DMA re-entrancy bugs"](https://patchew.org/QEMU/20240409105537.18308-1-philmd@linaro.org/)
- [NVD — CVE-2024-3446](https://nvd.nist.gov/vuln/detail/cve-2024-3446)
- Related: [e1000e DMA reentrancy UAF](qemu-e1000e-dma-reentrancy-use-after-free.md), [nvme DMA reentrancy UAF](qemu-nvme-dma-reentrancy-use-after-free.md), [address_space_map DMA reentrancy](qemu-address-space-map-dma-reentrancy-reentry-into-device.md)
