# Rowhammer.js

> A remote, software-induced Rowhammer fault attack that drops the privileged `clflush` instruction and hammers DRAM using only ordinary memory accesses — runnable from JavaScript in a browser.

## Mechanism

!!! note
    Native Rowhammer relies on `clflush` to evict an aggressor line so the next
    read re-activates the DRAM row. `clflush` is unavailable in sandboxed/managed
    environments such as JavaScript. Rowhammer.js removes that dependency by
    forcing eviction with **regular memory accesses only**: it builds an
    *eviction set* — a group of addresses that map to the same cache set — and
    accesses them in an order that defeats the CPU's complex (non-LRU) replacement
    policy. Each round evicts the aggressor line back to DRAM, so the loop keeps
    re-activating rows without any flush instruction or special privilege. This
    made it the first remote software-induced hardware fault attack.

The hard part is the access pattern: modern Intel LLC replacement is not simple
LRU, so a naive sequential walk over a congruent set does not reliably evict the
target. Rowhammer.js derives eviction strategies that reliably push the target
line out with regular loads, then drives a fully automated attack from inside a
browser.

## Walkthrough

The eviction-based hammer replaces the `clflush` of native Rowhammer with a walk
over a congruent eviction set:

```c
// agg_a, agg_b: aggressor addresses (same bank, different rows)
// evset_a, evset_b: addresses congruent with agg_a / agg_b in the LLC
for (;;) {
    *(volatile char *)agg_a;
    *(volatile char *)agg_b;
    for (size_t i = 0; i < EVSET_LEN; i++)   // evict agg_a back to DRAM
        *(volatile char *)evset_a[i];
    for (size_t i = 0; i < EVSET_LEN; i++)   // evict agg_b back to DRAM
        *(volatile char *)evset_b[i];
}
```

In JavaScript the same idea runs over a large typed array; transparent huge
pages and timing-based physical-layout inference are used to place aggressors in
the right bank without `/proc/self/pagemap`.

## Detection

Eviction-set hammering generates an anomalously high LLC-miss / DRAM-access rate
from a single thread; performance-counter monitoring can flag it. Unlike native
hammering it issues **no** `clflush`, so flush-instruction-based detectors miss
it.

## Mitigation

Standard Rowhammer hardware defenses (increased refresh, TRR, ECC) apply.
Browser-level mitigations reduced the precision of the timers and removed APIs
that helped build eviction sets, raising the cost of the JS variant.

## References

- [Rowhammer.js: A Remote Software-Induced Fault Attack in JavaScript (arXiv:1507.06955)](https://arxiv.org/abs/1507.06955)
- [Rowhammer.js (DIMVA 2016, Springer)](https://link.springer.com/chapter/10.1007/978-3-319-40667-1_15)
