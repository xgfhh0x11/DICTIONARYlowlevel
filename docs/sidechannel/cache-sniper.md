# Cache Sniper (timed eviction control)

> Evict a target cache line from a victim at a *precise* instant during its execution by using Intel TSX to detect the start of the victim operation and the known replacement policy to time the eviction — turning coarse cache attacks into surgical ones.

## Mechanism

!!! note
    Traditional cache attacks (Prime+Probe, Flush+Reload) observe *whether* a
    line was accessed across a whole victim operation; they cannot reliably
    evict a specific line at a chosen **moment** within that operation without
    explicit synchronization. Cache Sniper supplies that timing. It builds on
    two invariants. First, **Intel TSX** transactions abort when a monitored
    line is touched — wrapping a read-set around the victim's data lets the
    attacker detect the **exact start** of the victim operation (an abort fires
    the instant the victim accesses it). Second, the **cache replacement policy**
    is deterministic and reverse-engineered, and — crucially — cache-state
    changes made *inside* a TSX region **persist even if the transaction
    aborts**. Combining these, the attacker performs the classic *aim* (detect
    the operation start via abort), *wait* (spin a known number of cycles), and
    *shoot* (evict the target line exactly then) sequence, controlling *when* a
    line leaves the cache relative to the victim's progress.

## Walkthrough

```c
#include <immintrin.h>   // TSX: _xbegin/_xend/_xabort

// AIM: a TSX region with the victim's line in its read-set aborts the moment
// the victim touches it -> precise detection of operation start.
int aim_until_victim_touches(volatile char *victim_line) {
    unsigned status;
    while (1) {
        if ((status = _xbegin()) == _XBEGIN_STARTED) {
            (void)*victim_line;        // add to transactional read-set
            for (;;) cpu_relax();      // stay in TX until victim aborts us
            _xend();
        }
        if (status & _XABORT_CONFLICT) // conflict abort == victim accessed it
            return 1;                  // start detected
    }
}

void snipe(volatile char *victim_line, char *evset, long wait_cycles) {
    aim_until_victim_touches(victim_line); // AIM
    busy_wait_cycles(wait_cycles);         // WAIT a precise offset
    access_eviction_set(evset);            // SHOOT: evict the target line now
}
```

The persistence of intra-transaction cache changes across abort is what lets
the eviction "stick" at the chosen instant.

??? example "Expected results (Briongos et al.)"
    ```
    Sync:      TSX conflict-abort detects exact victim operation start
    Control:   aim / wait / shoot -> evict a chosen line at a chosen cycle
    Needs:     no special privilege, no explicit attacker<->victim sync
    Targets:   OpenSSL AES S-box key recovery; wolfSSL RSA exponent bits,
               both previously considered cache-attack-resistant
    ```

## Detection

Monitor for high TSX abort rates correlated with victim crypto operations;
performance counters on transactional aborts and eviction-set traversals.

## Mitigation

Disable TSX (microcode / OS); constant-time, cache-oblivious crypto that
removes secret-dependent line accesses entirely; cache partitioning;
scatter-gather / data-independent table access (though see CacheBleed for its
limits).

## References

- [CACHE SNIPER: Accurate Timing Control of Cache Evictions (arXiv:2008.12188)](https://arxiv.org/abs/2008.12188)
