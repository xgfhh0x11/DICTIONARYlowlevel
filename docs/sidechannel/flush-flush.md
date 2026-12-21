# Flush+Flush

> Time the `clflush` instruction itself — it is faster on an uncached line and slower on a cached one — to learn whether a victim touched a shared line, without ever issuing a memory access.

## Mechanism

!!! note "Why it works"
    `clflush` evicts a line from the whole cache hierarchy, but its **own
    execution time depends on whether the line is currently cached**: flushing a
    line that is present takes longer than flushing one that is already absent
    (the CPU must locate and invalidate it across levels). That timing difference
    is the channel.

    The leak/transmit/decode invariant — a stealthier sibling of
    [Flush+Reload](flush-reload.md):

    - **Leak:** the attacker flushes a chosen **shared** line and **times the
      flush**. A slow flush means the line was cached — i.e. the victim accessed
      it since the previous flush; a fast flush means it was uncached.
    - **Transmit/decode:** repeating flush-and-time over a monitored line yields
      the victim's access pattern directly from `clflush` latency.

    The key property: Flush+Flush makes **no memory accesses** at all. It causes
    **no cache misses** on the attacker side and minimizes cache hits, so the
    classic hardware-performance-counter detectors (which assume an attack
    inflates the attacker's hits/misses) **do not see it** — it is faster and
    stealthier, at the cost of a noisier, lower-resolution signal.

## Walkthrough

The single primitive is a timed `clflush`:

```c
// gcc -O2 -mclflushopt? no: plain clflush. x86-64.
#include <stdint.h>
#include <x86intrin.h>

static inline uint64_t flush_time(void *addr) {
    unsigned aux;
    uint64_t t0 = __rdtscp(&aux);
    _mm_clflush(addr);            // time the flush itself; no load!
    uint64_t t1 = __rdtscp(&aux);
    return t1 - t0;               // slow => line was cached (victim touched it)
}
```

Monitor a shared line by looping flush-and-time with a victim time slot:

```c
char *target = shared_map + OFFSET;     // line the victim also maps
for (;;) {
    nanosleep(&slot, NULL);             // victim runs
    uint64_t t = flush_time(target);    // slow => victim accessed target
    if (t > THRESHOLD) record_hit();    // (also re-flushes for next round)
}
```

Calibrate `THRESHOLD` at the valley between cached and uncached flush latencies.

??? example "Expected flush-latency separation (conceptual)"
    ```text
    flush of CACHED line   : ~180 cycles  (victim touched it)
    flush of UNCACHED line : ~140 cycles
    smaller gap than Flush+Reload -> noisier but stealthier
    ```

## Detection

- Harder to detect than Flush+Reload because the attacker generates few
  hits/misses; detectors must instead watch for **abnormally high `clflush`
  execution rates** rather than cache-miss counts.

## Mitigation

- Same structural defenses as Flush+Reload: avoid cross-boundary page sharing
  (disable KSM/dedup), constant-time code, restrict `clflush`/high-res timers.

## References

- [Flush+Flush: A Fast and Stealthy Cache Attack (arXiv 1511.04594, DIMVA 2016)](https://arxiv.org/abs/1511.04594)
- [IAIK/flush_flush reference code](https://github.com/IAIK/flush_flush)
