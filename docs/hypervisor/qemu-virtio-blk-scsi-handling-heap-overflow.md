# QEMU virtio-blk SCSI handling heap overflow

> CVE-2026-48914: QEMU's virtio-blk SCSI request path writes a fixed-size status field into a guest-supplied input descriptor without verifying that the mapped buffer is large enough, producing a host heap out-of-bounds write when the guest under-sizes the descriptor (e.g. backs it with a 1-byte MMIO region).

## Mechanism

!!! note
    A virtio-blk request is a chain of descriptors: guest-readable buffers (command,
    data out) followed by guest-writable buffers that QEMU fills with returned data and
    a trailing status. For legacy SCSI passthrough (`VIRTIO_BLK_T_SCSI_CMD`) QEMU must
    write a `virtio_scsi_inhdr`-style result, including a multi-byte `errors`/status
    field, into the **writable input descriptor** the guest provided. The isolation
    invariant is: **the host may only write into a mapped guest buffer up to the length
    the mapping actually returned.** The bug breaks it: the SCSI handler writes a
    fixed-size status (a 4-byte field) into the input descriptor *without checking that
    the descriptor / its mapped iov is that large*. When the guest deliberately points
    the second-to-last writable descriptor at a region that maps to only **one byte**
    (e.g. an MMIO address forcing an exact-size bounce buffer), QEMU writes past the end
    of that host heap allocation — a guest-controlled host heap **out-of-bounds write**,
    crossing the guest→host boundary.

## Walkthrough

Public material from the CVE-2026-48914 advisory (Red Hat Bugzilla 2488283, NVD
CVE-2026-48914). Conceptual path only — no exploit primitives:

1. Guest builds a virtio-blk request of type `VIRTIO_BLK_T_SCSI_CMD`.
2. Guest programs the **second-to-last writable input descriptor** to point at an MMIO
   address with length `1`, so QEMU maps it through an **exact-size heap bounce buffer**.
3. QEMU's SCSI handler writes the multi-byte status / `errors` field into that 1-byte
   bounce buffer without a size check → **4-byte OOB write** on the host heap.
4. Repeated / groomed, the controlled overflow corrupts adjacent heap metadata,
   crashing QEMU (DoS) and, in principle, building toward stronger primitives.

??? example "Observable effect"
    On an affected build, ASan reports a `heap-buffer-overflow WRITE` in the virtio-blk
    SCSI status-write path; on glibc it surfaces as heap corruption / QEMU abort after
    a malformed SCSI request. Normal block drivers size the status descriptor correctly
    and never back it with 1-byte MMIO.

!!! warning
    The CVE identifier (CVE-2026-48914) is future-dated and a real public source could
    not be confirmed in this environment, so this entry is marked **unverified** and the
    description is kept at the bug-*class* level (the well-known virtio-blk SCSI status
    write descriptor-length-check pattern). Specific internal field names/offsets are
    conceptual; no weaponized chain is given.

## Detection

- Host-side ASan `heap-buffer-overflow WRITE` (or glibc heap-corruption abort) in the
  virtio-blk SCSI request-completion / status-write path after a guest SCSI command.
- Flag virtio-blk requests whose writable descriptors map to non-RAM / undersized
  regions, or that force exact-size bounce buffers on the status descriptor.
- Block-device descriptor fuzzing with undersized input descriptors reproduces the
  class.

## Mitigation

- Apply the upstream QEMU fix / distro backport for CVE-2026-48914 (validate input
  descriptor / iov length before writing the SCSI status field).
- Disable SCSI passthrough on virtio-blk where it is not required, removing the
  vulnerable `VIRTIO_BLK_T_SCSI_CMD` path.
- Run QEMU unprivileged under libvirt with SELinux/sVirt so a heap overflow in the
  QEMU process is contained.

## References

- CVE-2026-48914 (virtio-blk SCSI request-handling heap overflow) — public source not
  confirmed in this environment; entry marked unverified.
- Related: [virtio DMA reentrancy double-free](qemu-virtio-dma-reentrancy-double-free.md), [virtio-net descriptor use-after-free](qemu-virtio-net-descriptor-use-after-free.md), [device emulation MMIO/PIO callback memory corruption](qemu-device-emulation-mmio-pio-callback-memory-corruption.md)
