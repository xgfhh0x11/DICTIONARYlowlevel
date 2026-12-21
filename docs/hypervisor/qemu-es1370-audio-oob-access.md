# QEMU es1370 audio OOB access (CVE-2020-13361)

> A guest-to-host out-of-bounds access in QEMU's emulated ENSONIQ ES1370 sound card where an unvalidated, guest-controlled frame count drives the audio-transfer loop past its buffer during an es1370 register write.

## Mechanism

!!! note
    The ES1370 model (`hw/audio/es1370.c`) streams audio by walking a channel's
    frame buffer: a frame count derived from guest-programmed registers tells
    `es1370_transfer_audio()` how many frames to move. The invariant is that this
    count, scaled to bytes, stays within the channel's mapped buffer. In
    CVE-2020-13361 the count is **not properly validated** against the buffer
    bounds, so when a guest writes the controlling registers (the
    `es1370_write()` path) it can set a frame count that makes the transfer loop
    index **outside** the intended region. The result is an out-of-bounds
    read/write in the *host* QEMU process driven purely by guest register values —
    crossing the guest→host boundary as at least a host crash/DoS.

This is an input-validation (bounds-check) failure in a device model, the same
class as [out-of-bounds-write](../primitive/out-of-bounds-write.md) and the
device OOB case [qemu-arm-gic-oob-heap-access](qemu-arm-gic-oob-heap-access.md).

## Walkthrough

From the public, already-patched advisory (SUSE/Red Hat CVE pages, Debian
DLA-2262-1, upstream `hw/audio/es1370.c` fix). Conceptual reproduction only.

1. The guest enables an ES1370 audio channel and programs its frame-buffer and
   frame-count registers via MMIO/PIO.
2. It chooses a frame count (and/or buffer parameters) that, when scaled by the
   per-frame size, exceeds the channel's mapped buffer.
3. The transfer is kicked through the register-write path; `es1370_transfer_audio()`
   loops over the inflated count, indexing **past the buffer end** — an
   out-of-bounds access in the host process.
4. On a vulnerable build this typically manifests as a QEMU crash (DoS).

!!! warning
    Historical, patched issue (QEMU ≤ 5.0.0). Rated low severity. This entry
    stays conceptual: it names the missing bound, not a tuned corruption primitive.

??? example "Missing-bound concept (shape of the fix)"
    ```c
    /* reject / clamp a guest-supplied frame count before transferring */
    if (frame_count > channel_buffer_frames(d, ch)) {
        return;  /* do not stream beyond the mapped buffer */
    }
    /* ... es1370_transfer_audio() over a validated count ... */
    ```

## Detection

- Host side: QEMU crash / AddressSanitizer **heap-buffer-overflow** or OOB-read
  reports rooted in `es1370_transfer_audio` / `es1370_write`
  (`hw/audio/es1370.c`), correlated with guest audio-device register writes.
- Behavioral: a guest programming ES1370 frame counts that imply transfers larger
  than the configured DMA buffer is anomalous.

## Mitigation

- Apply the upstream QEMU fix for CVE-2020-13361 (distro backports: Debian
  DLA-2262-1, SUSE, Red Hat) which validates the frame count before transfer.
- Do not expose the legacy `es1370` (or other unneeded legacy audio) device to
  untrusted guests; remove emulated sound cards from headless server VMs.
- Defense-in-depth: confine QEMU (seccomp, SELinux/sVirt) so an OOB access is a
  contained crash rather than host compromise.

## References

- SUSE — CVE-2020-13361: https://www.suse.com/security/cve/CVE-2020-13361.html
- Ubuntu — CVE-2020-13361: https://ubuntu.com/security/CVE-2020-13361
- Debian DLA-2262-1 (qemu security update): https://lists.debian.org/debian-lts-announce/2020/06/msg00032.html
