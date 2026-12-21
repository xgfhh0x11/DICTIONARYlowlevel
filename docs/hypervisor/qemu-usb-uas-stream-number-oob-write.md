# QEMU USB UAS stream-number OOB write (CVE-2021-3713)

> The emulated USB Attached SCSI (UAS) device uses a guest-supplied stream number to index per-stream arrays without bounds checking, allowing an out-of-bounds write in the host process.

## Mechanism

!!! note "Why the boundary breaks"
    The UAS device (`hw/usb/dev-uas.c`, `usb_uas_handle_data()`) indexes
    per-stream state arrays (`data3`/`status3`) by a guest-supplied stream
    number. The crossed invariant: *a stream index must be validated to be less
    than the number of allocated streams (`UAS_MAX_STREAMS`)*. Because the index
    was used unchecked, an out-of-range stream number drives an out-of-bounds
    write (NVD: CWE-787). The bug has existed since the device was introduced in
    QEMU 1.5.0.

## Walkthrough

Conceptual, from the public patch.

1. Guest uses a `usb-uas` device configured with streams.
2. Guest issues a DATA_IN/DATA_OUT or STATUS pipe request with a stream number
   greater than `UAS_MAX_STREAMS`.
3. The handler indexes the per-stream array out of bounds:

   ```c
   /* fixed shape */
   if (p->stream > UAS_MAX_STREAMS) { /* log error, STALL packet */ }
   ```

4. Result: host OOB write.

## Detection

- **Host-side:** QEMU crash during guest UAS activity; ASan/heap-guard flags the
  OOB in `usb_uas_handle_data`.
- **Behavioral:** UAS requests carrying out-of-range stream numbers are anomalous.

## Mitigation

- **Patch:** Apply the upstream fix ("uas: add stream number sanity checks") that
  validates the stream index for STATUS and DATA pipes and STALLs invalid
  packets; fixed in QEMU 6.2.0-rc0.
- **Configuration workaround:** Avoid exposing `usb-uas` to untrusted guests when
  not required.

## References

- [qemu-devel — uas stream number sanity checks](https://lists.nongnu.org/archive/html/qemu-devel/2021-10/msg04305.html)
- [Red Hat Bugzilla 1994640 — CVE-2021-3713](https://bugzilla.redhat.com/show_bug.cgi?id=1994640)
