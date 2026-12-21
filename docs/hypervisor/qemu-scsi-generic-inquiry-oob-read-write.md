# QEMU SCSI-generic INQUIRY OOB read/write (CVE-2019-6501)

> A guest-controlled SCSI INQUIRY (Supported VPD Pages) reply lets `scsi_handle_inquiry_reply()` index and write past the response buffer in the host QEMU process.

## Mechanism

!!! note "Why the boundary breaks"
    With a `scsi-generic` passthrough device, the guest can influence the bytes
    of an INQUIRY VPD-pages reply. In `scsi_handle_inquiry_reply()`
    (`hw/scsi/scsi-generic.c`) QEMU computes
    `page_idx = lduw_be_p(r->buf + 2) + 4` from that guest-influenced length and
    then sorts/writes the supported-page entry (page `0xb0`) into
    `r->buf[page_idx]` **without** validating `page_idx` against `r->buflen`.
    The crossed invariant: *a length field taken from device-reply data must be
    range-checked before it indexes the host response buffer*. Because it is not,
    the guest steers a heap out-of-bounds read and write inside the host process.

## Walkthrough

Conceptual reproduction from the public patch/advisory.

1. Guest is attached to a `scsi-generic` passthrough device.
2. Guest issues an INQUIRY for Supported VPD Pages whose reply length field is
   larger than the allocated `r->buflen`.
3. QEMU computes `page_idx` from that length and accesses
   `r->buf[page_idx]` beyond the buffer:

   ```c
   /* vulnerable shape */
   int page_idx = lduw_be_p(r->buf + 2) + 4;   /* guest-influenced */
   /* ... write page 0xb0 entry at r->buf[page_idx] without bounds check */
   ```

4. Result: heap OOB read + write in the host QEMU process.

## Detection

- **Host-side:** QEMU crash correlated with guest SCSI INQUIRY activity; ASan or
  heap-guard pages flag the OOB in the scsi-generic path.
- **Behavioral:** A guest emitting INQUIRY VPD replies with oversized length
  fields is anomalous for normal SCSI operation.

## Mitigation

- **Patch:** Apply the upstream fix "scsi-generic: avoid possible out-of-bounds
  access to r->buf" (Paolo Bonzini), which clamps
  `page_idx = MIN(page_idx, r->buflen)` and guards accesses with
  `if (page_idx < r->buflen)`. Distributed via RHSA-2019:2166/2425/2553.
- **Configuration workaround:** Avoid `scsi-generic` passthrough; prefer
  virtual disks (`virtio-blk`/emulated `scsi-hd`) when raw passthrough is not
  required.

## References

- [oss-security — CVE-2019-6501](https://www.openwall.com/lists/oss-security/2019/01/24/1)
- [qemu-devel — scsi-generic OOB patch](https://lists.gnu.org/archive/html/qemu-devel/2019-01/msg02324.html)
