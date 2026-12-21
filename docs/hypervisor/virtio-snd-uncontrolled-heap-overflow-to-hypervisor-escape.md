# virtio-snd uncontrolled heap overflow to hypervisor escape

> A guest-to-host escape (CVE-2024-7730) chaining an iovec underflow and a missing bounds check in QEMU's virtio-snd input path into an uncontrolled glibc heap overflow, then grooming the host heap to reach RIP control.

## Mechanism

!!! note
    A paravirtual virtio device is driven by the guest through **virtqueues**:
    the guest posts scatter/gather descriptors (an `iovec`) and the host device
    model reads/writes them. The isolation invariant is that the host must size its
    own buffer from, and bound every copy by, the *actual* iovec capacity. The
    virtio-snd PCM input path breaks this two ways: it computes its host buffer size
    as `iov_size(...) - sizeof(virtio_snd_pcm_status)` (an **integer underflow** when
    the guest supplies an empty/too-small iovec, under-allocating
    `VirtIOSoundPCMBuffer`), and then the consume path (`virtio_snd_pcm_in_cb`) bounds
    its write with a *different* size that does not subtract the 8-byte status header.
    Because the host then `AUD_read`s up to a guest-controlled `period_bytes`, audio
    bytes are written past the under-allocated chunk — an **uncontrolled heap
    overflow** of host (QEMU) memory crossing the guest→host boundary.

The overflow content is the audio stream itself (attacker-influenced but not
fully arbitrary), so the exploit is "uncontrolled": it corrupts only what the
allocator places adjacently and must be combined with precise heap grooming.

## Walkthrough

Public reference: the osec.io writeup "From virtio-snd 0-Day to Hypervisor Escape".
Conceptual, already-patched chain:

1. **Underflow:** in `virtio_snd_handle_rx_xfer`, the allocation size
   `iov_size(elem->in_sg, elem->in_num) - sizeof(virtio_snd_pcm_status)` underflows
   for an empty iovec, under-allocating the buffer.
2. **Size mismatch:** `virtio_snd_pcm_in_cb` bounds its copy with
   `iov_size(in_sg, in_num)` *without* subtracting the 8-byte status header — an
   8-byte+ out-of-bounds window.
3. **Uncontrolled write:** `AUD_read` copies up to
   `MIN(available, params.period_bytes - buffer->size)`; `period_bytes` is
   guest-controlled, so audio bytes overflow into the next heap chunk.
4. **Grooming:** the authors corrupt only the low byte of a `0x200` chunk's size
   field (biased u8 silence ≈ 0x80 tends to *grow* the size into the 0x210–0x2f0
   range), turning it into an oversized tcache entry. virtio-9p `P9_TXATTRCREATE`
   xattrs spray same-size chunks and punch holes for the overflow.
5. **Overlap → R/W:** freeing the oversized chunk and reclaiming it yields a chunk
   overlapping the next allocation, giving controlled read/write of that object.
6. **Leaks + RIP:** decode the glibc tcache `fd = next ^ (curr >> 12)` to recover a
   heap base; reclaim the overlapped region as a `V9fsFidState` (via `P9_TWALK`) to
   forge `fs.xattr.value`/`len`; place a `VirtIOSoundPCMBuffer` to leak its `.vq`
   pointer → `VirtQueue.handle_output` (a QEMU code pointer); overwrite
   `handle_output` with `system()` and `.vdev` with a command string, then notify the
   virtqueue.

!!! warning
    Patched issue documented for the bug class. Offsets, exact spray counts, and the
    end-to-end chain are intentionally omitted; this is the conceptual path.

## Detection

- Host side: QEMU crashes / `system()`-style child processes from a `qemu` parent
  correlated with virtio-snd activity; ASAN/valgrind builds flag the OOB write in
  `virtio_snd_pcm_in_cb`.
- Behavioral: a guest configuring tiny/empty virtio-snd input iovecs together with a
  large `period_bytes` is anomalous for a real audio driver.

## Mitigation

- Apply the QEMU fix for CVE-2024-7730: require `in_sg` size ≥
  `sizeof(virtio_snd_pcm_status)` before subtraction and use one consistent bound in
  allocation and consumption (and respect the real allocation in `AUD_read`).
- Do not expose virtio-snd to untrusted guests that do not need audio.
- Defense-in-depth: sandbox QEMU (seccomp, sVirt) so a host-process compromise is
  contained.

## References

- osec.io, "From virtio-snd 0-Day to Hypervisor Escape: Exploiting QEMU with an Uncontrolled Heap Overflow": https://osec.io/blog/2026-03-17-virtio-snd-qemu-hypervisor-escape/
- Red Hat Bugzilla — CVE-2024-7730 (virtio-snd heap buffer overflow in virtio_snd_pcm_in_cb): https://bugzilla.redhat.com/show_bug.cgi?id=CVE-2024-7730
