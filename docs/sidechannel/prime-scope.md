# Prime+Scope

> A high-precision Prime+Probe that overcomes the "observer effect": after priming, one **scope** line is the single next eviction candidate, so a *single* fast/slow access tells you the instant the victim touches the set — without disturbing the primed state.

## Mechanism

!!! note "Why it works"
    Classic Prime+Probe has an **observer effect**: probing the set means
    re-accessing *all* `W` eviction-set lines, which both takes many cycles
    (coarse temporal resolution) and re-primes the set as a side effect (so the
    measurement perturbs the very state being measured). You learn *that* a
    victim access happened during a window, but not precisely *when*, and you
    must re-prime before the next observation.

    Prime+Scope removes this by exploiting the **cache replacement policy**.
    After priming, the attacker arranges one particular line — the **scope
    line** — to be the *unique next eviction candidate* of the set. The
    invariant: *the first victim access that maps to the set evicts exactly the
    scope line and nothing else.* The attacker then repeatedly accesses **only
    the scope line**. As long as it stays cached the access is fast (a few
    cycles); the moment it turns slow, the victim has just accessed the set —
    and because only the scope line was disturbed, the rest of the primed set is
    intact, so monitoring can continue immediately without re-priming.

This decouples *detection* (a single, cheap, repeatable scope access) from
*priming* (done once), giving cycle-accurate timing of victim accesses and
making the channel suitable as a high-bandwidth, low-noise covert channel and a
precise eavesdropping primitive. The technique is by Antoon Purnal, Furkan Turan
and Ingrid Verbauwhede (CCS 2021), with an open-source implementation released
by KU Leuven COSIC. It is designed to work on both inclusive and non-inclusive
Intel last-level caches.

## Walkthrough

The core loop is: prime once → keep "scoping" the single sentinel line.

```c
// es[0..W-1] : congruent eviction set; es[SCOPE] is set up as the unique
// next-eviction candidate after priming (order/access pattern is policy-aware)
static inline void prime(void) {
    for (int i = 0; i < W; i++)            // fill the set
        (void)*(volatile char *)es[i];
    set_scope_as_next_victim(es);          // make es[SCOPE] the LRU/next-evict
}

static inline uint64_t scope(void) {       // ONE timed access
    unsigned aux;
    uint64_t t0 = __rdtscp(&aux);
    (void)*(volatile char *)es[SCOPE];     // the single sentinel access
    uint64_t t1 = __rdtscp(&aux);
    return t1 - t0;                         // slow => victim just hit the set
}
```

Usage — prime once, then poll the scope line at high rate:

```c
prime();
for (;;) {
    uint64_t t = scope();        // a few cycles normally...
    if (t > THRESHOLD) {         // ...slow => victim accessed THIS set, now
        record_timestamp();
        prime();                 // re-prime only after a detected event
    }
}
```

Because each detection costs only one access, the measurement window is far
finer than a full `W`-line probe, and the primed state is *not* destroyed by the
act of observing. The released artifact bundles the pieces this relies on:

```text
primescope_demo   basic Prime+Scope demonstration
evsets            eviction-set construction for inclusive AND non-inclusive caches
primetime         finds efficient PRIME access patterns (policy-aware ordering)
covert_inclusive  cross-core covert channel using variable-time memory accesses
```

!!! warning "Replacement-policy dependence"
    Setting the scope line as the deterministic next victim requires knowing /
    coercing the set's replacement behavior, so the prime ordering is tuned to
    the target microarchitecture (the `primetime` and `evsets` tools handle
    this). On caches with adaptive or randomized replacement the single-victim
    guarantee weakens.

## Mitigation

- **Constant-time code:** secret-independent memory accesses leave nothing
  set-specific for the scope line to observe.
- **Cache partitioning / coloring** denies the attacker a set shared with the
  victim.
- **Randomized caches** (ScatterCache, CEASER-S) break the fixed mapping; but
  note Prime+Prune+Probe targets those, so randomization is not a complete
  answer.

## References

- Antoon Purnal, Furkan Turan, Ingrid Verbauwhede. *Prime+Scope: Overcoming the
  Observer Effect for High-Precision Cache Contention Attacks.* ACM CCS 2021 —
  <https://dl.acm.org/doi/10.1145/3460120.3484816>
- Author PDF — <https://antoonpurnal.github.io/files/pdf/PrimeScope.pdf>
- Open-source implementation (KU Leuven COSIC) —
  <https://github.com/KULeuven-COSIC/PRIME-SCOPE>
