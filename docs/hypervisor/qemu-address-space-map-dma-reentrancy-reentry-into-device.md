# QEMU address_space_map / DMA reentrancy reentry into device emulation

> A device emulation bug class: a guest points a DMA descriptor at device MMIO so that QEMU's `address_space_map()` / dispatch re-enters the same (or another) device's I/O callback while it is mid-operation, corrupting host state. Mitigated upstream by the per-MemoryRegion `mem_reentrancy_guard`.

## Mechanism

!!! note
    To service guest DMA, QEMU translates a guest physical address and maps it into the
    host process with `address_space_map()` (or dispatches accesses through
    `memory_region_dispatch_read/write`). The hidden assumption is that a DMA target is
    plain **guest RAM**. But a guest can make the descriptor address resolve to a
    **device MMIO region** instead. When QEMU then performs the DMA access, the dispatch
    layer invokes that region's `MemoryRegionOps` read/write callback — so the access
    *re-enters device emulation*. If this happens while the originating device callback
    is still on the stack, the device's handler runs **recursively on its own
    half-updated state**. The isolation invariant QEMU must hold is: **while a device is
    processing one request, a guest-triggered DMA must not cause a device handler to run
    again on overlapping state.** Violating it yields classic memory-safety bugs whose
    write primitive executes in the **host** QEMU process: use-after-free (e1000e, NVMe),
    double-free (virtio), or a corrupted SCSI script pointer (lsi53c895a / CVE-2023-0330).
    Two concrete shapes exist: `mmio -> dma -> mmio` (a device MMIO handler issues DMA
    that re-enters MMIO) and `bh -> dma write -> mmio` (a scheduled bottom half does so).
    Because the re-entry crosses from guest-controlled descriptor data into host control
    flow, this class repeatedly produces guest→host escapes.

## Walkthrough

Public, patched material: Alexander Bulekov's upstream series *"memory: prevent
dma-reentrancy issues"* (merged QEMU 8.1, GitLab issue #556; motivated by lsi53c895a
reentrancy / CVE-2023-0330). Conceptual path only:

1. Guest programs a device's descriptor (ring entry, SGL, command block) so the
   buffer/next-pointer address falls inside a **device MMIO region**, not RAM.
2. The device's I/O callback (or its bottom half) calls into the DMA helpers, which
   `address_space_map()` / dispatch the access and **invoke a device callback again**.
3. The nested invocation mutates shared device state — freeing an object the outer call
   still references (UAF / double-free) or rewriting a script/DMA pointer — giving a
   host-side corruption primitive driven entirely by guest input.

Representative fix shape (from the cited series):

```c
/* MemoryRegion gains a reentrancy guard */
struct MemReentrancyGuard { bool engaged_in_io; };

/* dispatch checks/sets it around the device callback */
if (mr->dev && mr->dev->mem_reentrancy_guard.engaged_in_io) {
    /* nested re-entry into a device already in I/O -> reject/abort the access */
}
mr->dev->mem_reentrancy_guard.engaged_in_io = true;
... call MemoryRegionOps->write() ...
mr->dev->mem_reentrancy_guard.engaged_in_io = false;
```

For the `bh -> dma -> mmio` case the series added `qemu_bh_new_guarded()` so a device
can bind its reentrancy guard to its bottom half; ~40 files across SCSI/USB/virtio/
NVMe/display/net were switched to the guarded creator.

??? example "Observable effect on an unpatched build"
    On builds before the guard, descriptors aimed at device MMIO surface as ASan
    use-after-free / double-free reports inside a device callback, or a SIGSEGV from a
    corrupted DMA/script pointer. The guard turns the recursive re-entry into a rejected
    access (and a tracepoint), so the pathological path no longer corrupts state.

!!! warning
    Historical, fixed bug class (guard merged in QEMU 8.1; CVE-2023-0330 and the related
    e1000e/NVMe/virtio reentrancy CVEs). Only the disclosed structure and the upstream
    guard are shown — no offsets, heap-grooming, or end-to-end escape chain.

## Detection

- Host-side ASan UAF/double-free or SIGSEGV reports rooted in a device's
  `MemoryRegionOps` callback or bottom half, after the guest aimed a DMA descriptor at
  MMIO.
- On guarded builds, the `mem_reentrancy_guard` rejection path (tracepoints / rate-
  limited "nested I/O" warnings) flags devices being re-entered.
- DMA-reentrancy fuzzing (descriptors pointed at device MMIO; QEMU `--fuzz` generic
  device harness, HYPERPILL-style hardware-assisted fuzzing) reproduces the class.

## Mitigation

- Update to QEMU 8.1+ (or a distro backport) carrying the `mem_reentrancy_guard` /
  `qemu_bh_new_guarded()` series; apply per-device follow-up fixes (e1000e, NVMe,
  virtio CVE-2024-3446) on top.
- For a device that legitimately re-enters and must opt out, the upstream approach is
  an explicit, audited per-device disable — not removing the guard globally.
- Run QEMU unprivileged with sVirt/SELinux + seccomp; do not expose unneeded emulated
  devices to the guest (shrink the DMA-capable attack surface).

## References

- [QEMU patch series "memory: prevent dma-reentrancy issues" (v10, Alexander Bulekov)](https://patchew.org/QEMU/20230427211013.2994127-1-alxndr@bu.edu/)
- [GitLab issue #556 — Fix DMA MMIO reentrancy issues](https://gitlab.com/qemu-project/qemu/-/issues/556)
- [Red Hat — CVE-2024-3446 virtio DMA reentrancy (guard gap)](https://www.rapid7.com/db/vulnerabilities/redhat_linux-cve-2024-3446/)
- Related: [virtio DMA reentrancy double-free](qemu-virtio-dma-reentrancy-double-free.md), [e1000e DMA reentrancy UAF](qemu-e1000e-dma-reentrancy-use-after-free.md), [NVMe DMA reentrancy UAF](qemu-nvme-dma-reentrancy-use-after-free.md), [Tulip device DMA reentrancy](qemu-tulip-device-dma-reentrancy.md)
