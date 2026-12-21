# Prime+Probe

> Fill a cache set with your own lines, let the victim run, then re-access ("probe") the set and time it — a slowdown means the victim evicted one of your lines, revealing that it touched that set. No shared memory required.

## Mechanism

!!! note "Why it works"
    A set-associative cache maps each address to exactly one **set** of `W`
    ways. The set can hold at most `W` lines at once; bringing in a `W+1`-th
    line that maps to the same set forces an eviction. Prime+Probe turns this
    capacity conflict into a measurement.

    The attacker first builds an **eviction set**: a group of `W` addresses
    that all map to the same target set (congruent addresses). The invariant:
    *if the attacker fully occupies a set, then any later attacker access to it
    is fast — unless the victim touched the same set in between, in which case
    one attacker line was evicted and that access is now slow.* Timing the
    re-access therefore reveals **whether the victim accessed the set**,
    without sharing any memory with the victim.

Unlike Flush+Reload, Prime+Probe needs **no shared pages** and no `clflush`.
It only relies on *contention* for cache capacity, so it works across security
boundaries (cross-VM, cross-process). On Intel CPUs the last-level cache (LLC)
has historically been **inclusive**: evicting a line from the LLC also evicts
it from the private L1/L2 of *every* core, so an attacker on one core can use
LLC contention to spy on a victim running on another core. This is the basis of
the practical cross-core, cross-VM attack of Liu, Yarom, Ge, Heiser and Lee
(IEEE S&P 2015), which recovers a GnuPG El Gamal key across VMs. The original
cache-set contention idea is due to Osvik, Shamir and Tromer (CT-RSA 2006),
who used it against the AES T-tables in the L1 cache.

## Walkthrough

The two primitives are an accurate timer (`rdtscp`) and a congruent
**eviction set** for the target set.

```c
// gcc -O2 primeprobe.c -o pp   (x86-64)
#include <stdint.h>
#include <x86intrin.h>   // __rdtscp

// es[0..W-1] : W addresses that all map to the SAME cache set
void  *es[W];

static inline void prime(void) {
    for (int i = 0; i < W; i++)            // fill the target set with our lines
        (void)*(volatile char *)es[i];
}

static inline uint64_t probe(void) {
    unsigned aux;
    uint64_t t0 = __rdtscp(&aux);
    for (int i = 0; i < W; i++)            // re-access every line, timed
        (void)*(volatile char *)es[i];
    uint64_t t1 = __rdtscp(&aux);
    return t1 - t0;                         // slow => a line was evicted
}
```

The attack loop is prime → wait → probe:

```c
for (;;) {
    prime();                 // occupy the whole set
    nanosleep(&slot, NULL);  // give the victim a slot to run
    uint64_t t = probe();    // time the re-access
    record(t);               // t high => victim used this set
}
```

Building the eviction set is the crucial step. With 2 MB **huge pages** the low
21 address bits are attacker-controlled, which fixes the cache-set index bits
and (on a known machine) lets you enumerate congruent addresses; otherwise you
discover them dynamically (see `cache-eviction-set-construction`). After
calibration, primed (all-cached) and contended re-access times separate
cleanly:

```text
$ ./pp --calibrate
probe, no victim activity : ~120 cycles  (all W lines still cached)
probe, victim touched set : ~330 cycles  (>=1 line evicted -> DRAM refill)
threshold chosen          : ~220 cycles
```

??? example "Per-set activity trace over time (collapsed)"
    ```text
    set   timeline (one column = one probe slot;  # = contended)
    0040  ....#...........#.........#.............
    0041  ..........#..........#..........#.......
    0042  #.#.#.#.#.#.#.#.#.#.#.#.#.#.#.#.#.#.#.#.#  <- secret-dependent
    0043  ...............................#........
    ```

Monitoring many sets in parallel reconstructs the victim's secret-dependent
access pattern (e.g. which table/exponentiation lines it touched).

!!! warning "Non-inclusive caches"
    Newer Intel server CPUs (Skylake-SP onward) use a **non-inclusive** LLC,
    so plain LLC Prime+Probe no longer transparently sees the victim's private
    accesses. Follow-on work targets the directory/snoop filter instead, and
    Prime+Scope refines the high-precision variant.

## Detection

- **HPC monitoring:** elevated `LLC-load-misses` / `cache-misses` and repetitive
  walks over a fixed congruent address set are a behavioral signature
  (`perf stat -e LLC-load-misses,cache-misses`).
- Tight `rdtscp` + eviction-set-walk loops with no useful work resemble the
  Flush+Reload signature but without `clflush`.

## Mitigation

- **Constant-time code:** no secret-dependent memory addresses, so the set of
  accessed cache sets is independent of the secret.
- **Cache partitioning / coloring** (e.g. Intel CAT) to deny the attacker a
  shared, contended set with the victim.
- **Randomized caches** (ScatterCache, CEASER/CEASER-S) break the fixed
  address→set mapping so eviction sets are hard to build — though
  Prime+Prune+Probe still attacks these.

## References

- Fangfei Liu, Yuval Yarom, Qian Ge, Gernot Heiser, Ruby B. Lee. *Last-Level
  Cache Side-Channel Attacks are Practical.* IEEE S&P 2015 —
  <https://dl.acm.org/doi/10.1109/SP.2015.43>
- Dag Arne Osvik, Adi Shamir, Eran Tromer. *Cache Attacks and Countermeasures:
  the Case of AES.* CT-RSA 2006 — <https://eprint.iacr.org/2005/271>
