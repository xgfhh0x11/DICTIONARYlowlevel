# Evict+Time

> Measure the *victim's own* execution time after evicting a chosen cache set to learn whether the victim's secret-dependent code/data lives in that set — a no-shared-memory cache attack from the AES era.

## Mechanism

!!! note "Why it works"
    Evict+Time, introduced by Osvik, Shamir and Tromer against AES table
    lookups, does not time the attacker's own access. Instead it times **how
    long the victim takes to run**, as a function of cache state the attacker
    perturbed beforehand.

    The leak/transmit/decode invariant:

    1. **Trigger** one victim operation so its working set is cached and measure a
       baseline runtime.
    2. **Evict** a *specific* cache set (e.g. one corresponding to a particular
       AES T-table line) by accessing a contention set that maps to it.
    3. **Trigger** the victim again and **time it**. If the victim accesses an
       address in the evicted set, it now suffers a cache miss and runs
       **measurably slower**; if not, the runtime is unchanged.

    The differential runtime over the evicted set is the leak: it reveals
    *which* sets the secret-dependent computation touches, and thus
    secret-dependent table indices (key bytes for AES). No shared memory and no
    flush instruction are needed — only the ability to invoke the victim and
    time it, plus an eviction set
    (see [eviction set construction](../arch/cache-eviction-set-construction.md)).

## Walkthrough

The attacker repeatedly evicts a candidate set and times one victim invocation:

```c
// Conceptual Evict+Time round targeting cache set `s`.
uint64_t evict_time(int s, void **eviction_set_for[ /*set*/ ]) {
    trigger_victim();                 // warm the victim's working set
    access_set(eviction_set_for[s]);  // evict exactly cache set s
    uint64_t t0 = rdtscp();
    trigger_victim();                 // re-run; slower if victim uses set s
    return rdtscp() - t0;
}
// For AES: sweep s over the sets backing T-table lines; the sets that
// consistently slow the victim reveal secret-dependent lookup indices.
```

Averaging over many encryptions with chosen plaintexts statistically links slow
sets to key-byte hypotheses, recovering the key.

??? example "Expected differential (conceptual)"
    ```text
    set NOT used by victim : victim runtime ~ baseline
    set USED by victim     : victim runtime + extra-miss penalty
    correlation over plaintexts -> key bytes
    ```

## Mitigation

- Constant-time / cache-oblivious crypto (no secret-dependent table indices;
  e.g. bitsliced AES or AES-NI).
- Cache partitioning so the attacker cannot evict the victim's specific sets.

## References

- [Cache Attacks and Countermeasures: The Case of AES (CT-RSA 2006)](https://link.springer.com/chapter/10.1007/11605805_1)
- [Cache Attacks and Countermeasures: The Case of AES (IACR ePrint 2005/271)](https://eprint.iacr.org/2005/271.pdf)
