# Reload+Refresh

> A stealthy cross-core cache attack that monitors a victim's accesses **without evicting the victim's line** — it manipulates the last-level-cache replacement-policy state so the victim's data stays cached, causing almost no LLC misses and defeating miss-counter detectors.

## Mechanism

!!! note "Why it works"
    Classic shared-memory cache attacks ([Flush+Reload](flush-reload.md),
    [Evict+Reload](evict-reload.md)) work by **removing** the victim's line and
    later checking whether the victim brought it back. That removal forces a
    cache **miss** on the victim, which is exactly what hardware-performance-
    counter detectors look for.

    Reload+Refresh inverts the trick. Set-associative LLCs choose a victim line
    on a miss using a **deterministic replacement policy** — on the Intel parts
    studied, a **tree-based pseudo-LRU (PLRU)** per cache set. The replacement
    state is a small finite-state machine the attacker can reverse-engineer and
    drive: by accessing the congruent lines of a set in a **specific order**, the
    attacker can predict *exactly which way* the next miss will replace, and can
    arrange for the monitored victim line to sit in the way that will be evicted
    **next** — while still remaining resident.

    The leak/transmit/decode invariant:

    - **Setup (Reload):** prime the target set so the victim's line is present
      *and* the replacement state points at it as the next eviction candidate.
    - **Wait:** the victim runs. If it **accesses** the monitored line, that
      access updates the PLRU state (the line is now "recently used"), so it is
      **no longer** the next-to-evict; if it does *not* access the line, the
      state is unchanged.
    - **Refresh / decode:** the attacker performs one congruent access that
      triggers exactly one replacement. By **timing which line got evicted** —
      its own helper line versus the victim line — it learns whether the victim
      touched the monitored line, then restores the priming state for the next
      round.

    Because the victim's data is never evicted by the attacker, the victim
    suffers **no extra cache misses**: the channel is read from *replacement-state
    transitions*, not from cache misses, which is what makes it stealthy.

## Walkthrough

The primitive is a calibrated, timed access used to tell a cache hit from a
miss (same `rdtscp`/`maccess` building block as Flush+Reload):

```c
#include <stdint.h>
#include <x86intrin.h>

static inline uint64_t time_access(volatile char *p) {
    unsigned aux;
    uint64_t t0 = __rdtscp(&aux);
    (void)*p;                       // load
    uint64_t t1 = __rdtscp(&aux);
    return t1 - t0;                 // small => LLC hit, large => miss
}
```

Per monitored set, the attacker keeps an ordered set of **congruent** eviction
helpers `E[0..k]` (addresses mapping to the same LLC set as the victim line)
and drives the PLRU into a known state:

```text
1. RELOAD : access the victim line V and helpers E[] in the policy-derived
            order so that:
               - V is resident, and
               - the PLRU tree points at V as the NEXT eviction candidate.
2. WAIT   : let the victim execute its secret-dependent code.
3. REFRESH: issue ONE congruent access that causes a single replacement, and
            time it / probe E[] to see what got evicted:
               - if V was evicted  -> victim did NOT touch V this round
               - if V survived     -> victim DID touch V (its access moved V
                                        out of the next-evict slot)
4. restore the priming order and loop.
```

??? example "Demonstrated targets and detection signal (conceptual)"
    ```text
    Targets (paper):  AES T-table implementation -> recovered key bytes
                      RSA square-and-multiply    -> recovered exponent bits
    Platform:         Intel LLC with tree-PLRU replacement
    Detection signal: LLC-miss rate stays ~indistinguishable from a benign
                      process, because the victim line is never evicted by
                      the attacker. Miss-counter detectors that catch
                      Flush+Reload / Prime+Probe do not fire.
    ```

The order-of-access detail is the whole attack: the same loads in the wrong
order either evict the victim (becoming Evict+Reload, and noisy) or fail to set
up a deterministic single eviction. The replacement policy must be modeled
accurately for the prediction to hold.

## Detection

- Miss-rate / Flush+Reload detectors are **blind** to it: the attacker
  generates almost no victim-side or attacker-side LLC misses.
- Residual signals to watch instead: high rates of congruent-set accesses and
  the characteristic priming pattern; the authors note that **new** detection
  countermeasures are required because existing miss-based ones do not apply.

## Mitigation

- Structural defenses still hold: avoid cross-domain memory sharing
  (disable page deduplication/KSM), use constant-time / scatter-gather crypto
  so secrets do not select cache lines.
- Non-deterministic or randomized replacement policies remove the predictability
  the attack relies on; partitioning the LLC (e.g. cache coloring or way
  partitioning) prevents the attacker from sharing the victim's set.

## References

- [RELOAD+REFRESH: Abusing Cache Replacement Policies to Perform Stealthy Cache Attacks (USENIX Security 2020)](https://www.usenix.org/conference/usenixsecurity20/presentation/briongos)
- [RELOAD+REFRESH preprint (arXiv:1904.06278)](https://arxiv.org/abs/1904.06278)
