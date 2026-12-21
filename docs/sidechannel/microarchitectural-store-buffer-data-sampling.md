# Microarchitectural Store Buffer Data Sampling

> MSBDS / Fallout (CVE-2018-12126): leaks recently-written store-buffer data via store-to-load forwarding — the one [MDS](microarchitectural-data-sampling.md) leaf that lets an attacker partly *pick* which bytes leak.

## Mechanism

The **store buffer** holds the address and data of every pending store until it commits to the cache. To preserve program order, the core lets a younger load that overlaps a pending store **forward** the store's data instead of going to cache (store-to-load forwarding). MSBDS — the *Fallout* attack (VUSec / KU Leuven et al.) — abuses this: when a faulting or assisting load *appears* to match a store-buffer entry, the core may transiently forward **stale** store-buffer bytes, exposing data from a recently-retired store.

!!! note "Why it works"
    Forwarding is matched on a **partial address** (low bits), so a load can be
    served a store-buffer entry that does **not actually correspond to it**. That
    partial match is what makes MSBDS special: by aligning the load's address bits
    to a victim's store, the attacker exercises some **control over which entry
    leaks** — "store-to-leak forwarding" — rather than purely random sampling.
    Fallout used this to leak kernel writes and to defeat KASLR by observing where
    the kernel had recently stored.

## Walkthrough

Same leak/transmit/decode skeleton as the rest of MDS, but the sampled source is the store buffer reached through store-to-load forwarding; exfiltration is via [Flush+Reload](flush-reload.md).

1. **Prime the store buffer** — let the victim (or transitions like a syscall) leave secret data in pending stores.
2. **Open a transient window** with a faulting/asserting load whose low address bits match the target store entry.
3. **Sample.** The core transiently forwards the stale store-buffer bytes.
4. **Encode** the byte into a flushed probe array.
5. **Decode** by timing probe lines; repeat to beat noise.

??? example "Transient store-buffer sampling skeleton (conceptual)"
    ```c
    // probe[256 * 4096] flushed beforehand
    flush(probe);
    TRANSIENT {                          // faulting load, low bits matched to a store
        uint8_t v = *faulting_ptr;       // store-to-load forward of a STALE store byte
        (void)probe[v * 4096];           // encode into cache
    }
    // decode: time each probe[i*4096]; the fast line reveals the sampled byte
    uint8_t leaked = reload_index(probe);
    ```

## Detection

```console
$ cat /sys/devices/system/cpu/vulnerabilities/mds
Mitigation: Clear CPU buffers; SMT mitigated
```

MSBDS is reported under the shared `mds` sysfs node. Values: `Not affected`, `Vulnerable`, `Vulnerable: Clear CPU buffers attempted, no microcode`, or `Mitigation: Clear CPU buffers` with an SMT suffix.

## Mitigation

- **Buffer overwrite via `VERW` / `MD_CLEAR`:** updated microcode makes `VERW` overwrite the affected CPU buffers (including the store buffer); the kernel runs it **on return to user space and on VM entry**.
- **SMT considerations:** MSBDS is the **only MDS variant that is *not* exploitable across hyperthreads** — the store buffer is statically partitioned per thread. So unlike MFBDS/MLPDS, `VERW`-based buffer clearing closes MSBDS **without** requiring SMT to be disabled (this is why the `mds` node can read `SMT mitigated` rather than `SMT vulnerable` once microcode is present).
- Microcode lacking `MD_CLEAR` leaves `VERW` ineffective (the kernel reports the "no microcode" state).

## References

- [Fallout / RIDL: MDS attacks (mdsattacks.com)](https://mdsattacks.com/)
- [Linux kernel admin-guide: MDS (CVE-2018-12126, MSBDS)](https://www.kernel.org/doc/html/latest/admin-guide/hw-vuln/mds.html)
