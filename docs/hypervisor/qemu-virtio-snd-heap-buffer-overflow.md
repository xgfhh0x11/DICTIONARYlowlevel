# QEMU virtio-snd heap buffer overflow (virtio_snd_pcm_in_cb)

> CVE-2024-7730: a missing maximum-size bounds check in QEMU's virtio-snd PCM input callback lets a guest force a host-side heap buffer overflow when the receive iovec has no room for audio data.

## Mechanism

!!! note
    A virtio device is driven by the guest through **virtqueues**: the guest
    posts scatter/gather descriptors (an `iovec`) and the host device model
    fills them. For the PCM *input* (capture) path the host must treat the
    iovec's *total* capacity as a hard ceiling and never write past it. QEMU's
    `virtio_snd_pcm_in_cb()` instead used the per-buffer `buffer->size` field as
    a running **total-so-far accumulator** (the pattern the transmit path
    avoids) and looped writing audio without ever comparing it against the
    iovec's real size. When the guest publishes an `in_sg` iovec whose total
    length equals `sizeof(virtio_snd_pcm_status)` (the 8-byte status footer),
    the space available for audio data is **zero** — yet the callback keeps
    `AUD_read`-ing audio into the buffer, writing past the host allocation. The
    isolation boundary is crossed because guest-supplied descriptor geometry
    directly steers host (QEMU process) heap writes.

## Walkthrough

Conceptual, already-patched path (public material: GitLab issue #2427, fix
commit `98e77e3d`, and the osec.io writeup).

1. **Geometry:** guest enqueues an RX virtqueue element whose `in_sg`/`in_num`
   describe an iovec with total size `== sizeof(virtio_snd_pcm_status)` (8
   bytes), leaving zero data capacity.
2. **Allocation:** the host sizes the data region from
   `iov_size(in_sg, in_num) - sizeof(virtio_snd_pcm_status)`, i.e. **0 bytes**.
3. **Overflow:** `virtio_snd_pcm_in_cb()` runs the capture loop and writes
   incoming audio via `AUD_read` with a limit that does not account for the
   actual (zero) capacity, spilling audio bytes past the under-sized chunk.
4. **Corruption:** adjacent glibc heap metadata is clobbered. The osec.io
   research grooms a `0x200`-sized neighbor (a virtio-9p xattr value) and
   corrupts its size field to bootstrap further heap exploitation.

The fix adds the missing ceiling before any write:

```c
max_size = iov_size(buffer->elem->in_sg, buffer->elem->in_num);
for (;;) {
    if (buffer->size >= max_size) {
        return_rx_buffer(stream, buffer);
        break;
    }
    /* ... AUD_read into the remaining space ... */
}
```

!!! warning
    The overflow content is the audio stream — attacker-influenced but not
    fully arbitrary — so this is an *uncontrolled* overflow that must be paired
    with precise heap grooming to reach control. CVE-2026-3195 is an incomplete
    -fix regression of the same callback; confirm any backport actually bounds
    every write.

## Detection

- **Host/sandbox:** run QEMU under ASan/`-fsanitize=address`; the OOB write in
  `hw/audio/virtio-snd.c` is flagged immediately as a heap-buffer-overflow
  (this is exactly how fuzzing surfaced issue #2427).
- A guest publishing RX descriptors with total length equal to the status
  footer size (no data room) for `virtio-snd` is an anomalous, suspicious
  pattern a device-model monitor can log.
- Watch for QEMU crashes/aborts correlated with `virtio-snd` capture activity.

## Mitigation

- **Patch:** apply fix commit `98e77e3d` (QEMU ≥ 9.1.0) and the CVE-2026-3195
  follow-up; ensure the input callback bounds every write by
  `iov_size(in_sg, in_num)`.
- **Attack surface reduction:** do not expose `virtio-snd` to untrusted guests
  unless required; remove the device from VM configs that do not need audio
  capture.
- **Defense in depth:** run QEMU sandboxed (seccomp, `-sandbox on`), as a
  low-privileged confined process (SELinux/AppArmor `svirt`), so a host-side
  overflow has minimal blast radius.

## References

- [NVD — CVE-2024-7730](https://nvd.nist.gov/vuln/detail/cve-2024-7730)
- [Red Hat Bugzilla 2304289 (CVE-2024-7730)](https://bugzilla.redhat.com/show_bug.cgi?id=CVE-2024-7730)
- [QEMU fix commit 98e77e3d — virtio-snd: add max size bounds check in input cb](https://gitlab.com/qemu-project/qemu/-/commit/98e77e3dd8dd6e7aa9a7dffa60f49c8c8a49d4e3)
- [QEMU issue #2427](https://gitlab.com/qemu-project/qemu/-/issues/2427)
- [osec.io — From virtio-snd 0-Day to Hypervisor Escape](https://osec.io/blog/2026-03-17-virtio-snd-qemu-hypervisor-escape/)
