# CacheOut

> L1D Eviction Sampling (CVE-2020-0549): a directed MDS-class transient attack that leaks chosen L1-D cache lines as they drain through the line-fill buffer.

## Mechanism

CacheOut upgrades the Microarchitectural Data Sampling (MDS) family from "leak whatever happens to be in a CPU buffer" to "leak data you choose." When the core evicts a line from the L1 data cache, the evicted bytes transit the Line Fill Buffer (LFB) on their way out. A faulting or microcode-assisted load can then transiently forward that in-flight LFB data into the attacker's speculative window before the architectural fault retires, exactly as in ZombieLoad/RIDL.

!!! note
    The novelty is **direction**: by first evicting a *specific* L1D line (via cache conflict), the attacker controls which secret lands in the leaky buffer. This lets CacheOut sample the entire 32 KiB L1D across hyperthreads, processes, VMs, the user/kernel boundary, and out of SGX enclaves — and it partially undermines the L1D-flush mitigation that was supposed to protect SGX from L1TF/Foreshadow.

## Walkthrough

1. **Evict the target line.** Use cache contention to push a chosen L1D line out; the data flows through the LFB.
2. **Open a transient window.** Execute a faulting or assisting load (often inside a TSX transaction so the architectural fault is suppressed and the window stays tight).
3. **Encode the secret.** In the transient window, use the leaked byte to index a `FLUSH+RELOAD` probe array — the secret value selects a cache line.
4. **Decode.** After the window collapses, time reloads of each probe line with `rdtscp`; an access below the per-machine cache-hit threshold reveals the leaked byte.
5. **Repeat** byte-by-byte and average to beat noise.

??? example "Transient encode/decode skeleton (conceptual)"
    ```c
    // probe[256 * 4096] flushed beforehand
    if (tsx_begin() == TSX_OK) {
        char v = *evicted_secret_ptr;     // transient, faulting load
        (void)probe[v * 4096];            // encode into cache
        tsx_end();
    }
    // decode: time each probe[i*4096], hit => i is the secret byte
    ```

## Detection

Difficult from inside the victim. Host-side, abnormally high TSX-abort rates combined with tight eviction + timing loops are a weak heuristic signal.

## Mitigation

Intel microcode (INTEL-SA-00329) plus buffer-overwriting (`VERW`/`MD_CLEAR`) and L1D flush on context/VM switch; disabling SMT and TSX in high-assurance settings.

## References

- [CacheOut: Leaking Data on Intel CPUs via Cache Evictions](https://cacheoutattack.com/files/CacheOut.pdf)
- [Intel L1D Eviction Sampling / CVE-2020-0549 (INTEL-SA-00329)](https://www.intel.com/content/www/us/en/developer/articles/technical/software-security-guidance/advisory-guidance/l1d-eviction-sampling.html)
