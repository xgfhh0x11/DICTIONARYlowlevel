# CEASER-S skewed randomized cache

> Encrypted-address LLC with per-partition keys and periodic remapping, designed to make conflict-based eviction-set construction infeasible — but practically breakable.

## Mechanism

!!! note
    CEASER (Qureshi, ISCA 2019) replaces the fixed physical-address-to-set
    mapping with an **encrypted address**: a low-latency block cipher keyed per
    epoch maps a line address to its set index, so an attacker cannot statically
    know which addresses collide. The key is **rotated** at epoch boundaries
    (an access-count-based remap), invalidating any eviction set the attacker
    laboriously assembled. **CEASER-S** ("Skewed-CEASER") splits the cache into
    multiple **skewed partitions** — e.g. a 16-way cache into two 8-way halves —
    each with an **independent key**, so one line maps to a *different set in
    every partition*. To evict a victim the attacker must now build a set that
    dislodges the line from *all* of its partition locations simultaneously,
    which is exponentially harder than against a single-key randomized cache.

The invariant: an eviction set is only useful for a fraction of one epoch and
only partially overlaps the victim mapping across partitions, so reliable
Prime+Probe eviction never converges — *in theory*.

## Walkthrough

CEASER vs CEASER-S, the two design points:

- **CEASER** — one global encryption key over the whole cache; remap on an
  access-rate epoch tuned so eviction-set formation takes "years."
- **CEASER-S** — cache split into `S` skewed partitions (e.g. 2× 8-way),
  each with an independent cipher key; a line resides in a different set per
  partition. Combined with remapping.

The bypass — Purnal et al. (S&P 2021) generalize CEASER-S and ScatterCache into
one model and attack with **Prime+Prune+Probe (PPP)** using *generalized*
eviction sets (likely, not guaranteed, to evict the target):

```text
Prime   : access a candidate set of lines
Prune   : self-evict, keep only lines that survive (truly map to the set)
Probe   : measure which lines were evicted by the victim access
```

??? example "Reported PPP result against CEASER-S (S&P 2021)"
    > PPP "consistently obtains high-quality generalized eviction sets within
    > the rekeying period of the 1000N-instance of CEASER-S, with average
    > complexity ≈320N, leaving on average 68% of every rekeying period
    > available for exploitation."

    Conclusion: a usable eviction set is found *well within* CEASER-S's chosen
    remap period, so adding partitions without an aggressive enough remap rate
    does not close the channel.

## Detection

CEASER-S is a hardware design point, not observable software. Research probes
it by measuring whether Prime+Probe converges within the rekeying window
(it does, per PPP).

## Mitigation

To be secure, CEASER-S would need a remap rate so high it imposes unacceptable
performance overhead — hence "static encryption alone cannot guarantee
security." Contrast with [ScatterCache](scattercache.md) and the lower-overhead
[CEASER randomized cache](ceaser-randomized-cache.md).

## References

- [Systematic Analysis of Randomization-based Protected Cache Architectures (Purnal et al., IEEE S&P 2021)](https://antoonpurnal.github.io/files/pdf/SystematicAnalysis.pdf)
- [New Attacks and Defense for Encrypted-Address Cache (Qureshi, ISCA 2019)](https://dl.acm.org/doi/10.1145/3307650.3322246)
