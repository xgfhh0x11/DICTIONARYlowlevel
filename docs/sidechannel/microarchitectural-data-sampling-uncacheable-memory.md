# Microarchitectural Data Sampling Uncacheable Memory

> MDSUM (CVE-2019-11091): the variant of MDS that leaks data which is marked *uncacheable* and therefore never enters the caches — proving the leak comes from in-flight CPU buffers, not from the cache hierarchy.

## Mechanism

!!! note "Why it works"
    A natural assumption after Meltdown/[L1TF](meltdown-p.md) was: if data is never
    cached, it cannot be transiently leaked. **MDSUM disproves that.** Memory typed
    **uncacheable (UC)** — via MTRRs, PAT, or device/MMIO regions — bypasses the
    L1/L2/L3 caches entirely. Yet every load still threads its data through the
    core's **internal in-flight buffers**: the **line-fill buffer** and **load
    ports**. Those buffers are exactly what
    [MDS](microarchitectural-data-sampling.md) samples.

    So MDSUM is not a new buffer — it is the demonstration that the
    **MFBDS/MLPDS** leak (line-fill buffer / load port) fires **even on
    uncacheable memory**. The invariant: the secret never sits in a cache line,
    but it *does* transit a fill buffer or load port, and a faulting/asserting
    load transiently forwards that stale buffer value before the fault retires.
    This is why MDS is fundamentally a **buffer**-sampling family, not a
    cache-resident leak like L1TF.

    Tracked as **CVE-2019-11091**, part of Intel **INTEL-SA-00233** alongside
    MSBDS / MFBDS / MLPDS.

## Walkthrough

The exploitation pattern is identical to the rest of MDS — only the *source* of
the secret (a UC mapping) differs:

??? example "Sampling a secret from uncacheable memory (conceptual)"
    ```c
    // 'uc_ptr' targets a region typed uncacheable (MTRR/PAT/MMIO);
    // its bytes are never cached, but they still pass through the fill buffer.
    flush(probe);                        // probe[256 * 4096], pre-flushed
    TRANSIENT {                          // faulting / assisting load
        uint8_t v = *uc_ptr;             // stale fill-buffer / load-port byte
        (void)probe[v * 4096];           // encode into cache
    }
    uint8_t leaked = reload_index(probe);// Flush+Reload recovers the sampled byte
    ```

    As with all MDS, the value is *sampled* (not addressed), so attacks repeat and
    align the stream. The notable result is simply that **a no-cache data path is
    not a defense** against MDS — the leak follows the buffers.

## Detection

MDSUM shares the MDS reporting interface; there is no separate `sysfs` file:

```console
$ cat /sys/devices/system/cpu/vulnerabilities/mds
Mitigation: Clear CPU buffers; SMT vulnerable
```

A `Mitigation: Clear CPU buffers` line covers MDSUM too, since the same `VERW`
overwrite clears the fill buffer / load ports regardless of the source memory
type.

## Mitigation

- **`VERW` / `MD_CLEAR` buffer overwrite:** the standard MDS mitigation clears the
  line-fill buffer and load ports on return to user space and on VM entry — the
  uncacheable source makes no difference, because the cleared structures are the
  same buffers.
- **SMT:** like MFBDS/MLPDS, MDSUM is exploitable **across hyperthreads**, so
  full protection needs `mds=full,nosmt` (or `nosmt`) in addition to buffer
  clearing.
- CPUs enumerating `MDS_NO` (and not otherwise affected) need no software action.

## References

- [RIDL and Fallout: MDS attacks (mdsattacks.com)](https://mdsattacks.com/)
- [Intel MDS advisory (INTEL-SA-00233), CVE-2019-11091](https://www.intel.com/content/www/us/en/security-center/advisory/intel-sa-00233.html)
- [Linux kernel admin-guide: MDS](https://www.kernel.org/doc/html/latest/admin-guide/hw-vuln/mds.html)
