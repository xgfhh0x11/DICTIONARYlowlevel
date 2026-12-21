# QEMU SDHCI ineffective-patch OOB r/w (CVE-2021-3409)

> The original fix for the SDHCI SDMA/ADMA overflows (CVE-2020-17380/25085) was incomplete; crafted input could still start a bogus transfer and drive out-of-bounds reads/writes in the host process.

## Mechanism

!!! note "Why the boundary breaks"
    The earlier patch (commit `dfba99f17feb…`) left SDHCI transfer parameters
    insufficiently constrained in `sdhci_do_adma()` and
    `sdhci_sdma_transfer_multi_blocks()` (`hw/sd/sdhci.c`). Crucially, a data
    transfer could be *started even when the SD command failed or timed out*, and
    ADMA/SDMA descriptor counts remained unguarded. The crossed invariant: *no
    data transfer should run unless a command completed successfully and the
    descriptor-driven length stays within the buffer*. Because both conditions
    were unchecked, a privileged guest reaches an OOB read/write (NVD: CWE-119).

## Walkthrough

Conceptual, from the public patch.

1. Guest accesses the emulated SDHCI controller.
2. Guest issues a command that times out, then triggers a data transfer anyway,
   and/or supplies ADMA descriptors with unbounded counts.
3. The SDMA/ADMA engine performs an out-of-bounds host access.

The merged fix guards the data-present condition:

```c
/* fixed shape: don't transfer data on command timeout */
if (!timeout && s->blksize && (s->cmdreg & SDHC_CMD_DATA_PRESENT)) {
    /* ... start transfer ... */
}
```

## Detection

- **Host-side:** QEMU crash following SD command timeouts immediately preceding
  data transfers; ASan/heap-guard flags the OOB in `sdhci_do_adma` /
  `sdhci_sdma_transfer_multi_blocks`.
- **Behavioral:** Guest starting data transfers after failed/timed-out SD
  commands is anomalous.

## Mitigation

- **Patch:** Affects QEMU <= 5.2.0. Apply the Bin Meng series (Feb–Mar 2021);
  the verified fix commit `b263d8f928001b5cfa2a993ea43b7a5b3a1811e8`
  ("Don't transfer any data when command time out") adds the `timeout` guard and
  states it fixes CVE-2020-17380, CVE-2020-25085 and CVE-2021-3409.
- **Configuration workaround:** Do not expose emulated SDHCI to untrusted guests.

## References

- [oss-security — CVE-2021-3409](https://www.openwall.com/lists/oss-security/2021/03/09/1)
- [GitLab commit b263d8f9 — SDHCI timeout fix](https://gitlab.com/qemu-project/qemu/-/commit/b263d8f928001b5cfa2a993ea43b7a5b3a1811e8)
