# Microarchitectural Load Port Data Sampling

> MLPDS (CVE-2018-12127): leaks stale data in transit through the CPU's load ports as it enters the core — the [MDS](microarchitectural-data-sampling.md) leaf that samples the load-port path rather than the fill buffer or store buffer.

## Mechanism

Every load that executes is dispatched to a **load port**, the pipeline interface through which data enters the core from the memory subsystem (cache, fill buffer, or store-forwarding). MLPDS is the MDS leaf that samples *this* path: data being staged through the load ports (including their associated buffers, and sub-cache-line / split-load handling) can be transiently forwarded to a faulting or asserting load before the architectural fault retires.

!!! note "Why it works"
    Like its siblings, MLPDS is a **sampling** leak: the attacker reads whatever
    value happens to be transiting a load port, not a chosen address. The leak
    surfaces most readily for loads that the hardware handles specially — split
    or misaligned loads, and loads of certain widths — where stale port-staged
    bytes survive into the speculative window. It is the same transient-forward
    primitive as MFBDS/MSBDS, just keyed to a different internal structure on the
    load path.

## Walkthrough

The leak/transmit/decode loop is the standard MDS pattern: a faulting load samples the load-port path and the byte is exfiltrated through a [Flush+Reload](flush-reload.md) covert channel.

1. **Open a transient window** with a faulting or assisting load.
2. **Sample the load port.** The core transiently forwards a stale byte staged through the load port instead of the (faulting) architectural value.
3. **Encode** the byte into a flushed probe array.
4. **Decode** by timing each probe line; the fast line is the sampled byte.
5. **Repeat & filter** — sampling is noisy, so attacks loop and align the recovered stream.

??? example "Transient load-port sampling skeleton (conceptual)"
    ```c
    // probe[256 * 4096] flushed beforehand
    flush(probe);
    TRANSIENT {                          // faulting / assisting (often split) load
        uint8_t v = *faulting_ptr;       // forwards a STALE load-port byte
        (void)probe[v * 4096];           // encode into cache
    }
    // decode: time each probe[i*4096]; the fast line reveals the sampled byte
    uint8_t leaked = reload_index(probe);
    ```

## Detection

```console
$ cat /sys/devices/system/cpu/vulnerabilities/mds
Mitigation: Clear CPU buffers; SMT vulnerable
```

MLPDS shares the `mds` sysfs node with the other leaves (no dedicated file). Values: `Not affected`, `Vulnerable`, `Vulnerable: Clear CPU buffers attempted, no microcode`, or `Mitigation: Clear CPU buffers` with an SMT suffix.

## Mitigation

- **Buffer overwrite via `VERW` / `MD_CLEAR`:** updated microcode makes `VERW` overwrite the affected CPU buffers; the kernel runs it **on return to user space and on VM entry** so no stale load-port byte crosses a trust boundary.
- **SMT considerations:** like MFBDS (and unlike MSBDS), MLPDS **can be attacked across hyperthreads**, so `VERW` alone does not close the sibling-thread window while both threads run — `mds=full,nosmt` or disabling SMT is required for complete protection.
- Microcode lacking `MD_CLEAR` leaves `VERW` ineffective (the kernel reports the "no microcode" state).

## References

- [RIDL: Rogue In-Flight Data Load (mdsattacks.com)](https://mdsattacks.com/)
- [Linux kernel admin-guide: MDS (CVE-2018-12127, MLPDS)](https://www.kernel.org/doc/html/latest/admin-guide/hw-vuln/mds.html)
