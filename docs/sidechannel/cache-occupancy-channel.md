# Cache Occupancy Channel

> Instead of locating specific cache sets, measure how much of the **whole last-level cache** a victim occupies over time — a coarse but robust signal used for website fingerprinting from sandboxed JavaScript.

## Mechanism

!!! note
    Fine-grained cache attacks (Prime+Probe, Flush+Reload) pinpoint *which*
    cache set or line a victim touched, which requires constructing eviction
    sets and resolving addresses — fragile, and often blocked in sandboxes. The
    cache **occupancy** channel asks a coarser question: *how much of the LLC is
    the victim using right now?* The invariant: the attacker allocates a buffer
    roughly the size of the LLC and repeatedly accesses it; the **time to sweep
    its own buffer** rises and falls with how many lines the *victim* has
    evicted — i.e. with the victim's overall cache footprint. No eviction-set
    construction, no addresses, no high-resolution timer needed. Sampled over
    time, the occupancy trace becomes a feature vector. Different websites have
    distinctive memory/cache activity over a page load, so a classifier (often a
    neural net) maps the occupancy trace to the site — **website fingerprinting**
    that survives coarse timers and JS sandbox restrictions.

## Walkthrough

Runs as unprivileged code, including JavaScript in a browser tab, alongside the
victim activity (another tab / process loading a page).

1. **Allocate ~LLC-sized buffer** and continuously traverse it, recording sweep
   time as the occupancy sample:

```c
#define LLC_BYTES (8*1024*1024)     // ~ size of the last-level cache
static char buf[LLC_BYTES];

uint64_t occupancy_sample(void) {
    uint64_t t0 = now_ns();
    for (size_t i = 0; i < LLC_BYTES; i += 64)   // touch one line per stride
        sink += buf[i];
    return now_ns() - t0;            // longer sweep => victim used more cache
}
```

2. **Record a trace** of samples across the whole page load (e.g. a few
   thousand samples over several seconds).

3. **Classify.** Feed the occupancy time-series to a trained model
   (CNN/LSTM) that outputs the visited website.

??? example "Expected results (Shusterman et al.)"
    ```
    Signal:    whole-LLC occupancy over time (sweep latency)
    No need:   eviction sets, addresses, or a high-res timer
    Works in:  JavaScript, across browsers / Tor; resilient to coarse timers
    Use:       robust website fingerprinting, high closed/open-world accuracy
    ```

## Detection

Hard to distinguish from a memory-heavy benign workload; browser telemetry on
sustained full-cache sweeps is a weak heuristic.

## Mitigation

Cache partitioning (Intel CAT) per security domain; reducing JS timer
resolution and jitter (limits fine attacks but occupancy is robust to this);
cache-coloring / site isolation; randomized cache replacement and activity
masking.

## References

- [Robust Website Fingerprinting Through the Cache Occupancy Channel (USENIX Security 2019, arXiv:1811.07153)](https://arxiv.org/abs/1811.07153)
