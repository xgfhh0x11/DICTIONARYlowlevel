# DemoteContention

> A cross-core L3 contention channel built from continuous `cldemote`, offered as a Prime+Probe replacement that needs no addressing-function or replacement-policy reverse engineering.

## Mechanism

The attacker continuously `cldemote`s *their own* cache line (no shared memory needed) that maps to the same L3 set as a victim line, located via profiling. Because `cldemote` must interact with the L3 (or the cache directory) regardless of the line's cache state, victim activity that reaches L3 causes contention on that set/directory, producing a measurable spike in `cldemote` execution time.

!!! note
    This matters specifically on Intel **Sapphire Rapids / Emerald Rapids**, whose non-inclusive L3 defeats classic eviction-based cross-core attacks (Prime+Probe, Evict+Reload) except when the victim itself reaches L3 — exactly the regime DemoteContention exploits. Crucially it sidesteps the unsolved reverse-engineering of those CPUs' addressing/replacement functions and needs no physical addresses; the contention is observed even when the attacker's monitored line is not cached.

## Walkthrough

1. **Profile.** Find an attacker line co-resident in the victim's target L3 set.
2. **Loop.** Repeatedly `cldemote` that line with `rdtscp` timing.
3. **Read.** Detect latency spikes correlated with victim L3-reaching activity to recover the channel.

## Detection

Manifests as an elevated `cldemote` issue rate and L3/directory contention; no clean published detector noted.

## Mitigation

Restrict `cldemote` to privileged use or add timing noise; randomized/secure-cache designs target priming rather than this directory/contention effect. No vendor fix confirmed.

## References

- [A Systematic Evaluation of Novel and Existing Cache Side Channels (NDSS 2025)](https://www.ndss-symposium.org/ndss-paper/a-systematic-evaluation-of-novel-and-existing-cache-side-channels/)
- [Paper PDF (Rauscher et al.)](https://fabianrauscher.com/papers/demote.pdf)
