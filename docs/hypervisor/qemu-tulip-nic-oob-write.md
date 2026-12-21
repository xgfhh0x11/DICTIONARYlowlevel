# QEMU tulip NIC OOB write (CVE-2020-11102)

> The emulated tulip (21143) NIC copies guest-described frame data into fixed-size internal buffers without enforcing total length, allowing an out-of-bounds write in the host process.

## Mechanism

!!! note "Why the boundary breaks"
    The tulip model (`hw/net/tulip.c`) copies frame data described by guest DMA
    descriptors into fixed-size internal buffers (`s->rx_frame` on RX via
    `tulip_copy_rx_bytes()`/`tulip_receive()`, and `s->tx_frame` on TX via
    `tulip_copy_tx_buffers()`). The crossed invariant: *accumulated copy length
    must stay within buffer capacity*. Guest-controlled descriptor lengths are
    summed and copied without that check, so the write walks past the static
    buffer (NVD: CWE-787 OOB write). A related infinite loop in
    `tulip_xmit_list_update()` was addressed in the same work.

## Walkthrough

Conceptual, from the public advisory.

1. Guest configures a tulip NIC and programs DMA descriptors whose frame/buffer
   lengths exceed the internal frame buffer.
2. The RX/TX copy helper accumulates length and copies past the buffer:

   ```c
   /* fixed shape */
   if (s->rx_frame_len + len > sizeof(s->rx_frame)) return;  /* bounds check */
   ```

3. Result: host heap OOB write.

## Detection

- **Host-side:** QEMU crash during guest NIC activity; ASan/heap-guard flags the
  OOB in the tulip RX/TX copy path.
- **Behavioral:** Guest descriptor lengths exceeding a normal Ethernet frame are
  anomalous.

## Mitigation

- **Patch:** Apply the upstream fix (reported by Ziming Zhang and Li Qiang) that
  adds bounds checks before the frame copies and caps descriptor iteration at
  128; fixed after QEMU 4.2.0.
- **Configuration workaround:** Avoid the legacy tulip NIC for untrusted guests;
  prefer virtio-net.

## References

- [NVD — CVE-2020-11102](https://nvd.nist.gov/vuln/detail/CVE-2020-11102)
- [oss-security — CVE-2020-11102](http://www.openwall.com/lists/oss-security/2020/04/06/1)
