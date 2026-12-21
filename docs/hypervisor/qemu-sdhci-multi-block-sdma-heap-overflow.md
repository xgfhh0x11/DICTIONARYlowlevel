# QEMU SDHCI multi-block SDMA heap overflow (CVE-2020-17380)

> A crafted multi-block SDMA transfer through QEMU's SDHCI emulation drives data past the device's heap FIFO buffer in the host process.

## Mechanism

!!! note "Why the boundary breaks"
    In `sdhci_sdma_transfer_multi_blocks()` (`hw/sd/sdhci.c`) the transfer logic
    fails to keep the running data/block size within the heap-allocated
    `s->fifo_buffer[s->buf_maxsz]`. The crossed invariant is the same one every
    DMA-backed device model must hold: *guest-programmed block-size and block-count
    must be validated so the transfer cannot exceed the allocation*. With crafted
    transfer parameters the SDMA path writes beyond the buffer (NVD: CWE-787 OOB
    write), corrupting adjacent host heap. This is closely related to
    CVE-2020-25085 (BLKSIZE) and shares the eventual fix.

## Walkthrough

Conceptual, from the public advisory.

1. Guest accesses the emulated SDHCI controller.
2. Guest sets up a multi-block SDMA transfer with crafted block-size /
   block-count parameters.
3. The transfer loop exceeds `s->fifo_buffer` → host heap overflow.

## Detection

- **Host-side:** QEMU crash during guest SD/MMC SDMA activity; ASan/heap-guard
  flags the OOB write in the SDHCI multi-block path.
- **Behavioral:** Anomalous SDHCI transfer descriptors whose size exceeds the
  controller buffer.

## Mitigation

- **Patch:** Affects QEMU <= 5.0.0; resolved by the same upstream SDHCI series as
  CVE-2020-25085 / CVE-2021-3409. (Red Hat's shipped qemu-kvm lacked SDHCI
  support, so RHEL was not affected.)
- **Configuration workaround:** Avoid exposing emulated SDHCI to untrusted
  guests.

## References

- [NVD — CVE-2020-17380](https://nvd.nist.gov/vuln/detail/CVE-2020-17380)
- [Red Hat Bugzilla 1862167 — CVE-2020-17380](https://bugzilla.redhat.com/show_bug.cgi?id=1862167)
