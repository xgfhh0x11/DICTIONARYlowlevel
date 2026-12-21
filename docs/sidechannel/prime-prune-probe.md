# Prime+Prune+Probe

> A three-phase Prime+Probe variant for *randomized* caches: after priming, a **prune** phase removes the attacker's own self-evictions so the surviving lines form a stable, contention-ready set — defeating ScatterCache/CEASER-S eviction-set defenses.

## Mechanism

!!! note "Why it works"
    Randomized caches (ScatterCache, CEASER, CEASER-S) replace the fixed
    address→set mapping with a **keyed cryptographic function**, so an attacker
    can no longer compute a clean eviction set of congruent addresses. Worse,
    in *skewed* designs a single address maps to several possible locations,
    and a candidate group will randomly evict *itself* during priming, adding
    noise that swamps the victim's signal.

    Prime+Prune+Probe (PPP) fixes this with an extra step. After priming a large
    candidate set, the attacker **prunes**: it re-accesses the set repeatedly and
    drops any line that misses, because a miss means that line was self-evicted
    by another candidate. Re-accessing and dropping iteratively converges to a
    subset whose members **no longer evict each other** — they have reached a
    self-consistent "primed" state in the randomized cache. The invariant:
    *once a pruned set is stable, any subsequent miss on probe is caused by an
    outside access (the victim), not by self-contention.* This yields a reliable
    **probabilistic** eviction set even though no two addresses are guaranteed
    congruent.

PPP was introduced/used in the security analysis of randomization-based caches:
Purnal and Verbauwhede's note on profiling ScatterCache (2019), and the
systematic analysis by Purnal, Giner, Gruss and Yarom (IEEE S&P 2021). It
reframes ScatterCache's own "generalized eviction" analysis as a corner case of
PPP, and shows PPP obtains high-quality generalized eviction sets *within the
rekeying period*, making attacks previously assumed infeasible practical.

## Walkthrough

The three phases, conceptually:

```text
PRIME : access a large candidate pool C, loading it into the (randomized) cache.
PRUNE : repeatedly re-walk C; on each pass discard every line that MISSES.
        A miss => that line was evicted by another candidate (self-eviction).
        Repeat until a full pass produces no misses  => set P is now stable.
PROBE : let the victim run, then re-walk P.
        Any miss now is victim-induced (an outside access collided with P).
```

In pseudocode:

```c
// 1) PRIME: bring the whole candidate pool in
for (line *x = C; x < C + N; x++) touch(x);

// 2) PRUNE: iterate to a self-stable working set P
do {
    progress = 0;
    for (line *x in current_set) {
        if (is_miss(time_access(x))) {   // self-evicted by a sibling
            drop(x);                     // remove from the set
            progress = 1;
        }
    }
} while (progress);                       // until a clean full pass: P is stable

// 3) PROBE: detect victim contention
victim_runs();
for (line *x in P)
    if (is_miss(time_access(x))) report_victim_access();
```

Because the address→set mapping is secret, PPP works *statistically*: a stable
pruned set covers some fraction of the cache, and a victim access has a known
probability of colliding with it. Aggregating across many trials recovers the
secret-dependent access. The efficiency gain is large — the ScatterCache
profiling note reports relaxing the number of observable victim accesses needed
to build a reliable eviction set from roughly `2^25` down to under `2^10` in an
8-way, 11-index-bit configuration, several orders of magnitude fewer.

!!! warning "Probabilistic, and racing the rekey"
    PPP sets are never perfectly congruent, so detection is statistical and
    needs repetition. Randomized caches also **rekey** periodically; the whole
    profile-then-exploit sequence must complete within one rekeying epoch, which
    is why profiling efficiency is the central metric in this line of work.

## Mitigation

- **Frequent rekeying** with a short epoch shrinks the window in which a pruned
  set stays valid (the defense PPP is explicitly designed to outrun).
- **Skewed randomization with more skews** (e.g. CEASER-S) raises the profiling
  cost but, per the systematic analysis, does not by itself stop PPP.
- Pair randomization with **partitioning / constant-time code** so even a built
  eviction set carries no secret-dependent signal.

## References

- Antoon Purnal, Lukas Giner, Daniel Gruss, Ingrid Verbauwhede. *Systematic
  Analysis of Randomization-based Protected Cache Architectures.* IEEE S&P 2021 —
  <https://antoonpurnal.github.io/files/pdf/SystematicAnalysis.pdf>
- Antoon Purnal, Ingrid Verbauwhede. *Advanced profiling for probabilistic
  Prime+Probe attacks and covert channels in ScatterCache.* (2019) —
  <https://arxiv.org/abs/1908.03383>
