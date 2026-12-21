# Website Fingerprinting (cache)

> Identifying which website a victim is loading by measuring last-level-cache occupancy from JavaScript and classifying the resulting activity traces with deep learning.

## Mechanism

!!! note "The invariant"
    Classic cache attacks like [Prime+Probe](prime-probe.md) target *specific* cache sets and must defeat address-space randomization to find the right ones. Shusterman et al. (USENIX Security 2019) take the opposite tack: instead of resolving conflicts in chosen sets, they measure the **aggregate occupancy of the entire last-level cache**. The attacker JavaScript allocates a buffer the size of the LLC and repeatedly sweeps (reads) it; the time to sweep the whole buffer is roughly proportional to how many cache lines the *victim* is currently using, because the victim's accesses evict the attacker's buffer. As a page loads, its rendering, layout, and network activity produce a characteristic time-series of cache occupancy — a fingerprint. Because the channel needs no precise addressing, it is **robust** to memory randomization and to the cache-set-targeting defenses introduced after Spectre. It also tolerates coarse timers: when a browser restricts clock resolution (Tor's ~100 ms), the attack switches from *measuring sweep latency* to *counting how many full-cache sweeps fit into one timeslot*, preserving the signal. The occupancy trace is then classified by a neural network.

## Walkthrough

Conceptual reconstruction of the published JavaScript methodology.

1. **Allocate an LLC-sized buffer.** Size it to roughly the last-level cache so a full sweep touches the whole cache.

   ```js
   const LLC_BYTES = 8 * 1024 * 1024;      // ~match target LLC size
   const buf = new Uint8Array(LLC_BYTES);
   const STRIDE = 64;                       // one access per cache line
   ```

2. **Sweep and time (high-resolution timer available).** Each sweep's latency tracks victim cache pressure:

   ```js
   function sweepLatency() {
     const t0 = performance.now();
     for (let i = 0; i < buf.length; i += STRIDE) buf[i]++;
     return performance.now() - t0;
   }
   ```

3. **Count sweeps (coarse timer, e.g. Tor's 100 ms).** When the clock is blunt, count how many full sweeps complete inside one timeslot instead of timing one sweep:

   ```js
   function sweepsPerSlot(ms = 100) {
     const end = performance.now() + ms; let n = 0;
     while (performance.now() < end) { for (let i = 0; i < buf.length; i += STRIDE) buf[i]++; n++; }
     return n;
   }
   ```

4. **Record a trace while the victim navigates, then classify.** The occupancy time-series is fed to a **CNN** or **LSTM** classifier trained on labeled site loads.

!!! warning
    The occupancy channel is resilient to defenses aimed at conflict-based attacks (randomization, set isolation) and survives reduced-resolution timers, which is why it remained effective on hardened mainstream browsers and even Tor Browser at the time of publication.

??? example "Expected behavior"
    ```
    closed-world, 100 websites, mainstream browsers:
      CNN/LSTM accuracy ~70-90% (reported 72.5% - 91.4% across OS/browser)
    Tor Browser (sweep-counting): ~45-47%
    open-world (100 sensitive + 5000 non-sensitive): ~70-90%
    ```

## Detection

The attack is ordinary JavaScript performing memory accesses, so it is hard to distinguish from legitimate workloads. Heuristics include flagging pages that allocate cache-sized buffers and sweep them in tight loops while another tab/process is active.

## Mitigation

- Inject artificial cache activity / noise — the authors note this can substantially degrade or eliminate the channel in the Tor Browser.
- Coarsen or jitter timers (helps but does not defeat the sweep-counting variant).
- Cache partitioning between origins/processes.
- Related: [cache-occupancy-channel](cache-occupancy-channel.md), [javascript-prime-probe](javascript-prime-probe.md), [prime-probe](prime-probe.md).

## References

- [Shusterman et al., Robust Website Fingerprinting Through the Cache Occupancy Channel — USENIX Security 2019](https://www.usenix.org/conference/usenixsecurity19/presentation/shusterman)
- [Robust Website Fingerprinting Through the Cache Occupancy Channel (arXiv:1811.07153)](https://arxiv.org/abs/1811.07153)
