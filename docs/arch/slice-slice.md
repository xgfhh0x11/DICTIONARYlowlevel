# Slice+Slice (fast LLC eviction set generation)

> Identifying which LLC slice an address maps to via a microarchitectural timing race, then using the slice function to propagate eviction sets across page offsets — building full eviction sets in under two seconds.

## Mechanism

!!! note
    Intel last-level caches are split into per-core **slices**; a physical address
    is mapped to a slice by an undisclosed, often **non-linear** hash over
    physical-address bits, which makes building eviction sets expensive.
    Slice+Slice exploits a **microarchitectural race between two memory accesses** —
    one to the target address, one to a known-slice "compare" address — and infers
    the target's slice from their relative timing ("win probability"). Knowing the
    slice of one address lets the attacker extrapolate the slice mapping to other
    addresses and **propagate eviction sets across 4 KB page offsets**, so only a
    small fraction of eviction sets has to be built the slow (conventional) way.

## Walkthrough

The slice is identified by a "comparator gate" race timed with `RDTSCP`, using
speculative execution and conditional return-address modification to amplify the
timing gap:

```text
1. issue access to target T and to compare address C (known slice s_C) concurrently
2. RDTSCP-time which access "wins" the comparator gate
3. win-probability distribution => infer slice(T)
4. use the recovered hash to extrapolate slice mappings and propagate
   eviction sets across page offsets
```

??? example "Reported results"
    - Full eviction-set generation in ~0.7 s on Intel i7-9850H and ~1.6 s on
      i9-10900K, both with non-linear slice hashes.
    - Only ~15-22% of total eviction sets need conventional construction; the rest
      are propagated across page offsets.
    - Slice-identification accuracy ~97% from any core.

## Mitigation

Randomized/skewed cache indexing that changes the slice mapping over time
(CEASER-style schemes), and cache partitioning, raise the cost of recovering the
slice function and reduce the reusability of propagated eviction sets.

## References

- [Slice+Slice Baby: Generating Last-Level Cache Eviction Sets in the Blink of an Eye (arXiv:2504.11208)](https://arxiv.org/abs/2504.11208)
