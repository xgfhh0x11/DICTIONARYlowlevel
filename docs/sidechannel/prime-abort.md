# Prime+Abort

> A timer-free Prime+Probe variant: prime an LLC eviction set inside an Intel TSX transaction, then let the hardware *itself* signal a victim access by aborting the transaction the instant the monitored line is evicted — no `clflush`, no timer, no probe step.

## Mechanism

!!! note "Why it works"
    Intel TSX (Restricted Transactional Memory, RTM) tracks a transaction's
    read/write set in the cache. If any line in that set is **evicted** — for
    example because another core's access forces a cache conflict — the hardware
    must **abort** the transaction and reports a *conflict* abort. That abort is
    delivered **synchronously and immediately** to the failing thread.

    Classic [Prime+Probe](prime-probe.md) infers eviction by *timing* a later
    "probe" of the eviction set: slow probe ⇒ something evicted a line ⇒ the
    victim used the corresponding set. Prime+Abort replaces that whole
    measurement with the transactional-abort signal:

    1. **Prime** — inside `_xbegin()`, touch an eviction set that fully occupies
       the target cache set, making those lines part of the transaction's
       tracked set.
    2. **Wait** — spin until the transaction either commits or aborts.
    3. The victim's access to the same set evicts one of the primed lines, which
       **conflicts with the transaction's tracked set and triggers an abort**.

    The invariant: *cache contention that would silently change timing in
    Prime+Probe instead deterministically aborts a TSX transaction.* This makes
    the channel **timer-free** (defeating defenses that degrade/disable
    fine-grained timers), needs no `clflush`, and is an *event* rather than a
    sampled measurement — so the attacker is notified at the moment of access
    instead of polling fixed intervals.

## Walkthrough

The monitor wraps the eviction set in an RTM transaction and classifies the
abort status. A *conflict* abort (`_XABORT_CONFLICT`) means the watched set was
touched.

```c
// gcc -O2 -mrtm prime_abort.c -o pa
#include <immintrin.h>   // _xbegin, _xend, _XABORT_* status flags
#include <stdint.h>

extern char **eviction_set;   // lines that fill the target cache set
extern int    set_size;

// Returns 1 if the monitored set was accessed by someone else, else 0.
int prime_and_wait(void) {
    unsigned status = _xbegin();
    if (status == _XBEGIN_STARTED) {
        // PRIME: bring the eviction set into the transaction's tracked set
        for (int i = 0; i < set_size; i++)
            (void)*(volatile char *)eviction_set[i];
        // WAIT: spin so a conflicting victim access can abort us
        for (volatile int j = 0; j < SPIN; j++) { }
        _xend();                 // committed: nobody touched the set
        return 0;
    }
    // Aborted. A cache conflict (victim eviction) sets _XABORT_CONFLICT.
    return (status & _XABORT_CONFLICT) ? 1 : 0;
}
```

Driving it as a monitor loop:

```c
for (;;) {
    if (prime_and_wait())
        record_event(rdtsc());   // victim touched the set right now
}
```

Calibrate by confirming a *deliberate* eviction aborts with the conflict status:

```text
$ ./pa --selftest
xbegin ok, primed 12-way set
forced foreign access to set ...
abort status = 0x06   -> _XABORT_CONFLICT bit set   (eviction detected)
self-test PASS
```

Reported results from the paper: on Intel **Skylake**, Prime+Abort reaches a
maximum detection speed **~3× higher** than state-of-the-art LLC Prime+Probe
while producing **fewer false positives**, and—being timer-independent—resists an
important class of timer-based cache defenses.

!!! warning
    Prime+Abort requires **Intel TSX (RTM)** to be present and enabled.
    Microcode updates and errata have disabled TSX on many parts (TAA
    mitigations), so the technique only applies where RTM is available.

## Detection

- TSX transaction-abort rates are observable via performance counters
  (`cpu/tx-abort/`, `RTM_RETIRED.ABORTED*`); a process with a high, structured
  conflict-abort rate around shared cache sets is a strong signature.

## Mitigation

- **Disable TSX/RTM** (microcode / `tsx=off`) removes the abort oracle entirely.
- Standard cache-side-channel hygiene: avoid secret-dependent memory access
  patterns (constant-time code), partition shared LLC (e.g. Intel CAT),
  cache-coloring.

## References

- Craig Disselkoen, David Kohlbrenner, Leo Porter, Dean Tullsen. *Prime+Abort: A Timer-Free High-Precision L3 Cache Attack using Intel TSX.* USENIX Security 2017 — <https://www.usenix.org/conference/usenixsecurity17/technical-sessions/presentation/disselkoen>
- Paper PDF — <https://cseweb.ucsd.edu/~tullsen/primeabort.pdf>
