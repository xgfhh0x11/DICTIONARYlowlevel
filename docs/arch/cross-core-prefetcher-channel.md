# Cross-Core Prefetcher Channel (PrefetchX)

> PrefetchX abuses Intel's undocumented XPT (eXtended Prediction Table) LLC-miss predictor — a global, cross-core structure — as a cache-agnostic covert and side channel.

## Mechanism

!!! note "Theory / invariant"
    The **XPT ("eXtended Prediction Table")** is not a spatial/temporal cache
    prefetcher; it is an **LLC-miss predictor sitting in parallel to the
    last-level cache**. When XPT predicts that a load will miss the LLC, it issues
    the DRAM read in parallel with the LLC lookup, producing an "optimized LLC
    miss" that is measurably faster than a normal miss.

    PrefetchX reverse-engineers XPT as a **global, fully-associative table of 256
    entries**, one per 4 KiB page, **shared by all cores and processes**. A page
    becomes "enabled" after accumulating **>= 32 LLC misses**; eviction uses a
    **global LRU** across all processes. Two properties make it a channel:

    - **Cross-core:** because the table is a single shared structure, a page
      trained on one core changes what another core observes — no shared cache
      line and no SMT sibling required.
    - **Cache-agnostic:** the leakage primitive is the *XPT entry state*
      (trained vs. evicted/reset), read purely via load latency. The cache
      hierarchy is never the signal, so cache partitioning and cache-based
      detection (cf. [Prime+Probe](../sidechannel/prime-probe.md),
      [Flush+Reload](../sidechannel/flush-reload.md)) do not apply.

    Two root causes are exploited: **(1) XPT eviction** — with only 256 entries,
    victim memory activity evicts the attacker's oldest entry via LRU; and
    **(2) TLB flush** — flushing a page's TLB mapping also resets its XPT entry,
    so context switches, swaps, and permission changes are observable.

## Walkthrough

Latency tiers measured with `rdtsc` on Ice Lake: LLC hit < 160 cycles; normal LLC
miss 350+ cycles; **optimized (XPT) LLC miss ~170-330 cycles**. The gap between a
normal miss and an optimized miss carries the bit.

??? example "PrefetchX-Evict primitive (no shared memory)"
    ```
    # 1. PRIME: access >256 distinct 4 KiB pages so a target/oldest XPT
    #          entry is tracked (table is global, fills across cores).
    # 2. WAIT:  victim performs an operation (e.g. RSA 'square') that issues
    #          >=32 LLC misses, evicting the attacker's oldest XPT entry.
    # 3. PROBE: re-access the oldest page; measure latency.
    #          optimized-miss latency  -> entry still trained (no victim activity)
    #          normal-miss latency     -> entry evicted   (victim ran the op)
    ```

    `PrefetchX-Flush` (requires shared memory, lower noise, higher throughput):
    the sender resets/flushes a shared page's XPT state or not to encode a bit;
    the receiver re-checks the trained page roughly every 1 us. "Did not reset
    XPT" = 1, "reset" = 0.

Demonstrated results (paper numbers, AWS `m6i.4xlarge`, Xeon Platinum 8375C):

- **Covert channels:** PrefetchX-Flush **122 KiB/s at <1% error**; PrefetchX-Evict
  **21 KiB/s at <8% error**.
- **RSA side channel:** Square-and-Multiply RSA in latest MbedTLS and GnuPG 1.4 —
  one private-exponent byte in ~20 s, extrapolated to a full 2048-bit key in
  **~80 minutes**.
- **Keystroke** and **network-traffic** side channels via the normal-vs-optimized
  miss latency difference.

!!! warning "Footguns"
    - The **"X" in XPT is "eXtended," not "cross."** XPT is the Extended
      Prediction Table; PrefetchX is the *attack* that exploits it across cores.
    - XPT is essentially undocumented — described only briefly in Intel's 3rd-gen
      Xeon HPC tuning guide, not in the architecture manual.
    - The channel works **cross-core and across hyperthreads where no context
      switch occurs**, so simply clearing XPT on context switch is insufficient.

## Detection

Cache-based detectors do not see this channel because it never uses the cache
hierarchy as its signal. Detection must instead watch for the XPT-priming
behavior (sweeping >256 pages) or anomalous optimized-miss latency patterns.

## Mitigation

- **Disable the XPT prefetcher** — fully blocks the leak but costs performance on
  memory-intensive, irregular-access workloads.
- **Partition XPT** (preferred) using the **ASID and CoreID tags already present
  in each entry**, so entries cannot be evicted/observed across cores or across
  processes — leakage-free without disabling the feature.
- Validated on **3rd-generation Intel Xeon (Ice Lake / Sunny Cove)**; disclosed
  to Intel PSIRT.

## References

- [PrefetchX: Cross-Core Cache-Agnostic Prefetcher-Based Side-Channel Attacks (authors' PDF, HPCA 2024)](https://www.comp.nus.edu.sg/~tcarlson/pdfs/chen2024nccapsac.pdf)
- [arXiv:2306.11195 — New Cross-Core Cache-Agnostic and Prefetcher-based Side-Channels](https://arxiv.org/abs/2306.11195)
- [IEEE Xplore: PrefetchX](https://ieeexplore.ieee.org/document/10476423/)
