# SPOILER (memory order buffer leak)

> A timing leak in Intel's speculative load / store-to-load-forwarding logic: because dependency resolution first compares only partial (page-offset) address bits, a deliberately crafted load reveals when its physical page aliases preceding stores, leaking up to ~20 bits of the physical address and accelerating Rowhammer and cache attacks.

## Mechanism

!!! note
    Intel cores execute loads speculatively ahead of older stores and use the
    **Memory Order Buffer (MOB)** — store buffer plus load buffer — to enforce
    ordering. A load may **forward** data from a pending store if their
    addresses might alias. To decide this *before* full physical addresses are
    known, the disambiguation logic compares only the low **12 page-offset
    bits** ("4K aliasing"). When the partial comparison hits but the full
    physical addresses differ, the speculation is wrong: the load is **squashed
    and reissued**, and that re-resolution costs cycles. SPOILER's invariant:
    the *latency* of this squash-and-reissue depends on how many higher
    physical-address bits actually alias. By filling the store buffer with
    addresses that 4K-alias a timed load and sweeping the page frame, an
    unprivileged process (even JavaScript) reads out physical-address structure
    of its *own* virtual pages without any privileged mapping interface.

## Walkthrough

The signal is a latency staircase keyed to address aliasing. Reported
approximate latencies: ~30 cycles with no dependency, ~100 cycles with 4K
aliasing only among the stores, ~200 cycles with 4K aliasing between load and
stores, and a **distinctive high-latency peak at 1 MB aliasing** — i.e. when the
low **20 physical-address bits** match, marking a shared eviction-set page.

1. **Fill the store buffer** with stores whose target addresses 4K-alias a
   target load address (same page offset, different pages).

```c
// Conceptual SPOILER probe: time a load after a window of aliasing stores,
// sweeping the page index. WINDOW ~ store-buffer depth (e.g. ~64; larger on
// newer microarchitectures). A latency peak marks higher-bit aliasing.
for (size_t page = 0; page < PAGE_COUNT; page++) {
    flush_window();
    for (int i = 0; i < WINDOW; i++)
        store_buf[i * PAGE_SIZE + offset] = 0;   // 4K-aliasing stores
    t0 = rdtscp();
    sink = probe[page * PAGE_SIZE + offset];      // timed dependent load
    t1 = rdtscp();
    latency[page] = t1 - t0;                       // peak => physical aliasing
}
```

2. **Sweep the page frame** of the load and record latency per page. Peaks
   recur at the aliasing period, exposing the high-order physical bits that the
   OS would otherwise hide behind virtual-to-physical translation.

3. **Exploit the leak.** Knowing which virtual pages share physical
   eviction-set bits lets the attacker build cache eviction sets far faster
   (reported ~4096x speedup of eviction-set search) and place
   **deterministic double-sided Rowhammer** aggressor rows around a victim row.

??? example "Expected behavior"
    ```
    Root cause: partial-address (12-bit) memory disambiguation in the MOB
    Signal:     load latency after a window of 4K-aliasing stores
    Latencies:  ~30 (none) / ~100 (store 4K) / ~200 (load+store 4K) / peak @ 1 MB
    Leak:       ~20 low physical-address bits of the attacker's own pages
    Boosts:     ~256x v->p reverse-engineering, ~4096x eviction-set search,
                deterministic double-sided Rowhammer
    Scope:      unprivileged, works from sandboxes (JavaScript); CVE-2019-0162
    ```

## Detection

The probe is heavy on stores and `rdtscp`-style timing; performance-counter
monitoring of high memory-disambiguation squash / machine-clear rates can flag
it, but with high false positives.

## Mitigation

No microcode fix fully removes the root cause; it is inherent to speculative
store-to-load forwarding on affected Intel cores. Limit fine-grained timers and
sandbox timer resolution to blunt the channel. Because the payoff is Rowhammer
and eviction-set construction, harden those: ECC/TRR DRAM and cache-partitioning
help downstream. Related primitives:
[../arch/store-to-load-forwarding.md](../arch/store-to-load-forwarding.md),
[../arch/memory-disambiguation-prediction-abuse.md](../arch/memory-disambiguation-prediction-abuse.md),
[../arch/rowhammer.md](../arch/rowhammer.md).

## References

- [Islam et al., "SPOILER: Speculative Load Hazards Boost Rowhammer and Cache Attacks" (USENIX Security 2019)](https://www.usenix.org/conference/usenixsecurity19/presentation/islam)
- [SPOILER preprint (arXiv:1903.00446)](https://arxiv.org/abs/1903.00446)
- [SPOILER proof-of-concept (CVE-2019-0162)](https://github.com/saadislamm/SPOILER)
