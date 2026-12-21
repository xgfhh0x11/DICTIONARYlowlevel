# Set-Associative Cache Eviction

> The fundamental primitive behind cache attacks: in an a-way set-associative cache, accessing a+1 addresses that map to the same set evicts whatever was there.

## Mechanism

!!! note
    In an `a`-way set-associative cache, each address maps to exactly one **cache
    set**, which holds `a` lines (ways). When a set already holds `a` lines and a
    new congruent line is accessed, the cache must evict one resident line to make
    room. An **eviction set** is a collection of addresses containing at least
    `a+1` mutually congruent addresses (mapping to the same set); accessing them
    clears any prior content from that set. This is the core primitive for
    Prime+Probe, Rowhammer eviction-based hammering, and transient-execution
    attacks: it lets an attacker force a known set state and then detect a victim's
    access by the latency of a subsequent probe. A small random set is unlikely to
    be an eviction set, but the probability grows quickly with size — motivating a
    "collect a large candidate set, then minimize it" approach.

## Walkthrough

The classic minimization removes one address and retests whether the remaining
set still evicts the target; that is `O(N^2)` accesses. A group-testing
reformulation reduces a size-N eviction set to its minimal core in `O(N)`:

```c
// prime: access every line in the candidate set
for (line in evset) access(line);
// later, probe target; if it is slow, the set evicted it (set is an eviction set)
t0 = rdtsc(); access(target); t1 = rdtsc();
bool evicted = (t1 - t0) > THRESHOLD;
```

??? example "Cache model used in the analysis (Intel Skylake LLC)"
    - 8 slices, 1024 sets per slice, 64-byte lines, associativity a = 12.
    - The naive reduction is O(N^2); a threshold group-test reduces it to O(N),
      confirmed to grow linearly in practice on Skylake and working even with no
      control over the virtual-to-set mapping.

## Mitigation

Larger associativity, randomized/skewed cache indexing (e.g. CEASER-style
mappings), and cache partitioning raise the cost of finding and using eviction
sets. Adaptive replacement policies and TLB thrashing also reduce reliability.

## References

- [Theory and Practice of Finding Eviction Sets (IEEE S&P 2019, arXiv:1810.01497)](https://arxiv.org/abs/1810.01497)
- [Theory and Practice of Finding Eviction Sets (IEEE Xplore)](https://ieeexplore.ieee.org/document/8835261/)
