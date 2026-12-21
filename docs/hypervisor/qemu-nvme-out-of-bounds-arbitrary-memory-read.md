# QEMU NVMe out-of-bounds arbitrary memory read (unvalidated guest offset)

> An out-of-bounds read (CVE-2021-3947) in QEMU's NVMe `nvme_changed_nslist()` Get-Log-Page handler, where a guest-controlled log-page offset is not validated against the buffer, leaking adjacent host memory back to the guest.

## Mechanism

!!! note
    NVMe Get Log Page lets the guest read controller logs into a guest buffer, and
    supports a guest-supplied **offset** (`off`) into the log plus a length. QEMU's
    Changed-Namespace-List handler `nvme_changed_nslist()` in `hw/nvme/ctrl.c` copies
    from a fixed-size log buffer at that offset. The isolation invariant is that
    `off` must stay within the log buffer so the device only returns its own log
    bytes. The bug: `off` (and the partially guest-controlled length) are used to
    index/copy **without validating `off` against the buffer size** — an `off` larger
    than the buffer underflows/over-indexes, so the device reads *past* the intended
    buffer and returns adjacent QEMU-process memory to the guest.

This crosses the host→guest boundary as an information-disclosure primitive: a
malicious guest with NVMe access reads host process memory it should never see (heap
contents, pointers usable to defeat ASLR), which is the leak half of a typical escape
chain. It pairs naturally with the NVMe reentrancy UAF (CVE-2021-3929) in published
PoCs.

## Walkthrough

Public, already-patched material: Red Hat Bugzilla 2021869 and upstream fix commit
`e2c57529c9306e4` (fixed ~QEMU 6.2). Conceptual reproduction path only:

1. Guest issues a **Get Log Page** admin command for the Changed Namespace List,
   choosing a log-page **offset `off`** (and length) under its control.
2. `nvme_changed_nslist()` uses `off` to position the copy into the fixed log buffer
   but does not check `off`/length against the buffer bounds.
3. With `off` set beyond the buffer (e.g. > 4096), the copy sources bytes from host
   memory adjacent to the log buffer.
4. Those out-of-bounds bytes are returned in the command's DMA result → the guest
   reads leaked host memory.

!!! warning
    Historical, patched issue. Conceptual only; no offsets or weaponized leak chain.

??? example "Representative fix shape (illustrative)"
    ```c
    /* fixed: validate guest offset before using it */
    if (off >= sizeof(nslist)) {
        return NVME_INVALID_FIELD | NVME_DNR;   /* reject OOB offset */
    }
    trans_len = MIN(sizeof(nslist) - off, buf_len);
    return nvme_c2h(n, ((uint8_t *)nslist) + off, trans_len, req);
    ```

Expected observable: a guest reading non-zero/garbage bytes from a Changed-Namespace
log page with a large offset; under ASan, a heap-buffer-overflow READ in
`nvme_changed_nslist`.

## Detection

- Host side: ASan/instrumented builds report a heap OOB read in `nvme_changed_nslist`.
- Behavioral: a guest issuing Get-Log-Page with offsets beyond the log size is
  anomalous; log/audit NVMe admin commands with out-of-range `off`.
- Leaked content surfacing in the guest (non-log bytes) is the observable signal.

## Mitigation

- Apply the QEMU fix for CVE-2021-3947 (commit `e2c57529c9306e4`): validate the
  guest-supplied log offset/length against the buffer before copying.
- Keep NVMe emulation patched and disable the emulated NVMe device for guests that do
  not need it, shrinking attack surface.
- Defense-in-depth: deprivilege/sandbox QEMU (seccomp, sVirt) to limit what host
  memory an info-leak can reach.

## References

- Red Hat Bugzilla 2021869 (CVE-2021-3947, QEMU NVMe out-of-bounds memory read): https://bugzilla.redhat.com/show_bug.cgi?id=2021869
- QiuhaoLi, "Recursive MMIO VM Escape PoC" (CVE-2021-3929/3947): https://github.com/QiuhaoLi/CVE-2021-3929-3947
