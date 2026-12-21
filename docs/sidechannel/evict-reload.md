# Evict+Reload

> A Flush+Reload variant that uses cache **eviction** instead of `clflush` to reset shared-line state — enabling the attack where the flush instruction is unavailable or restricted (e.g. ARM, JavaScript).

## Mechanism

!!! note "Why it works"
    Evict+Reload shares the invariant of [Flush+Reload](flush-reload.md): *the
    cache state of a shared line is an observable side effect of a victim's
    access*. The only difference is **how the attacker resets the line**:

    - Flush+Reload uses `clflush` to evict a chosen shared line from the whole
      hierarchy.
    - Evict+Reload instead **evicts the target line by contention** — it accesses
      an **eviction set** of other addresses that map to the same cache set,
      forcing the target out (see
      [eviction set construction](../arch/cache-eviction-set-construction.md)).

    The three steps then mirror Flush+Reload:

    1. **Evict** the shared line (access the eviction set).
    2. **Wait** while the victim runs.
    3. **Reload** the shared line and time it — fast means the victim re-fetched
       it (touched it), slow means it is still uncached.

    This matters because **no flush instruction is required**: it works on
    architectures without an unprivileged flush (notably **ARMv7/ARMv8** in the
    ARMageddon work) and in **JavaScript**, where `clflush` is unavailable.

## Walkthrough

The attacker needs a shared mapping with the victim and an eviction set for the
target line's set:

```c
// Conceptual Evict+Reload round on a shared line `target`.
void evict_set(void **es, size_t n) {     // n addresses in target's cache set
    for (size_t i = 0; i < n; i++) (void)*(volatile char *)es[i];
}

uint64_t probe(volatile char *target, void **es, size_t n) {
    evict_set(es, n);                 // step 1: evict target by contention
    nanosleep(&slot, NULL);           // step 2: let the victim run
    uint64_t t0 = rdtscp();
    (void)*target;                    // step 3: reload + time
    return rdtscp() - t0;             // fast => victim accessed target
}
```

Building a correct, minimal eviction set is the hard part; once calibrated, the
hit/miss separation is the same as Flush+Reload.

??? example "Expected reload timing (conceptual)"
    ```text
    victim touched line  : ~80  cycles  (cache hit)
    victim idle          : ~250 cycles  (DRAM)
    threshold = valley between the peaks
    ```

## Mitigation

- Same as Flush+Reload: constant-time code, no secret-dependent memory accesses,
  and disabling cross-boundary page sharing (KSM / dedup).
- Cache partitioning / coloring raises the cost of building eviction sets.

## References

- [ARMageddon: Cache Attacks on Mobile Devices (USENIX Security 2016)](https://www.usenix.org/conference/usenixsecurity16/technical-sessions/presentation/lipp)
- [ARMageddon paper PDF (arXiv 1511.04897)](https://arxiv.org/pdf/1511.04897)
