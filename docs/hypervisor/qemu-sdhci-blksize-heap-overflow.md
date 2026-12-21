# QEMU SDHCI BLKSIZE heap overflow (CVE-2020-25085)

> A guest write to the SDHCI `BLKSIZE` register drives a multi-block SDMA transfer past the device's heap FIFO buffer in the host QEMU process.

## Mechanism

!!! note "Why the boundary breaks"
    QEMU's SD Host Controller (`hw/sd/sdhci.c`) buffers transfers in a
    heap-allocated FIFO `s->fifo_buffer` sized to `s->buf_maxsz`. During a
    multi-block SDMA transfer (`sdhci_sdma_transfer_multi_blocks()`) the per-block
    size is taken from the guest-programmed `SDHC_BLKSIZE` register. The crossed
    invariant: *the per-block transfer size must remain within
    `s->fifo_buffer[s->buf_maxsz]`*. A guest that programs a `BLKSIZE` exceeding
    `buf_maxsz` makes the DMA engine read/write past the heap buffer (NVD:
    CWE-787, OOB write; the OOB surfaces in `flatview_read_continue`).

## Walkthrough

Conceptual, from the public advisory.

1. Guest has access to the emulated SDHCI controller.
2. Guest writes an oversized value to `SDHC_BLKSIZE`.
3. Guest starts a multi-block SDMA transfer; the per-block size exceeds
   `buf_maxsz`, so the transfer indexes past `s->fifo_buffer` → host heap
   overflow.

## Detection

- **Host-side:** QEMU crash during guest SD/MMC activity; ASan/heap-guard flags
  the OOB in the SDHCI SDMA path.
- **Behavioral:** Guest programming `BLKSIZE` larger than the controller's
  buffer maximum is anomalous.

## Mitigation

- **Patch:** Affects QEMU <= 5.0.0; resolved by Bin Meng's 2021 SDHCI series
  that bounds block/dword counts (the same series that fixed CVE-2020-17380 and
  CVE-2021-3409).
- **Configuration workaround:** Do not expose an emulated SDHCI device to
  untrusted guests if not required.

## References

- [NVD — CVE-2020-25085](https://nvd.nist.gov/vuln/detail/CVE-2020-25085)
- [oss-security — CVE-2020-25085](https://www.openwall.com/lists/oss-security/2020/09/16/6)
