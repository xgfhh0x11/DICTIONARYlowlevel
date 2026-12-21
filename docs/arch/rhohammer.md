# rhoHammer

> Reviving Rowhammer on modern Intel parts by using non-blocking software prefetch instructions instead of loads to drive DRAM row activations.

## Mechanism

!!! note
    Rowhammer needs a very high rate of row **activations** within one refresh
    window (`tREFI ≈ 7.8 µs` on DDR4) to leak enough charge from an aggressor row
    into its neighbours. On recent Intel cores (Alder/Raptor Lake), conventional
    load-based hammering — even with `clflush` — can no longer reach the
    activation rate required, because each load *blocks* until the line returns.
    rhoHammer replaces the read with an x86 software-prefetch instruction
    (`PREFETCHT2` / `PREFETCHNTA`). A prefetch is **non-blocking**: it retires as
    soon as address translation completes and the memory request is queued, so the
    pipeline does not stall waiting on DRAM. This lets the core issue activations
    far faster and exploit multi-bank parallelism, pushing the activation rate back
    above the bit-flip threshold on parts where load hammering fails.

Three obstacles have to be solved for prefetch hammering to work: the complex
(undisclosed) DRAM address mapping, the activation-rate requirement, and the
re-ordering of prefetches by speculative/out-of-order execution. rhoHammer
addresses the last with control-flow obfuscation and NOP-based pseudo-barriers
so the prefetches actually issue in the intended order.

## Walkthrough

The inner hammer body issues prefetches to the aggressor addresses rather than
loads. Conceptually:

```asm
; row_a, row_b = aggressor rows in the same bank, different rows
loop:
    prefetchnta (row_a)     ; non-blocking activate, no pipeline stall
    prefetchnta (row_b)
    ; pseudo-barrier / control-flow obfuscation keeps issue order
    dec    rcx
    jnz    loop
```

The paper reports `PREFETCHT2` and `PREFETCHNTA` as the empirically best
performers (the ISA also offers `PREFETCHT0`/`PREFETCHT1`). To target rows the
attacker first reverse-engineers the DRAM address mapping with a pairwise
deduction method that completes in under 10 seconds (versus hundreds–thousands
of seconds for prior tools).

??? example "Reported results (2-hour campaigns)"
    - Comet Lake (i7-10700K): up to ~257,881 flips, ≈187K flips/min — about 112×
      the load-based baseline.
    - Rocket Lake (i7-11700): ≈47K flips/min (≈47×).
    - Alder Lake (i9-12900): ≈995 flips/min; end-to-end exploit ≈3 min 8 s.
    - Raptor Lake (i7-14700K): ≈2,291 flips/min — the first reported flips on
      Raptor Lake, where load-based baselines produce none; exploit ≈51 s.

## Mitigation

Hardware: in-DRAM and memory-controller mitigations that bound the per-window
activation effect (TRR/PRAC-style refresh management) raise the bar regardless of
*how* the activations are issued. Prior software defenses that throttle or
account for load traffic do not necessarily observe prefetch-driven activations,
so prefetch hammering can evade defenses tuned to load patterns.

## References

- [ρHammer: Reviving RowHammer Attacks on New Architectures via Prefetching (arXiv:2510.16544)](https://arxiv.org/abs/2510.16544)
- [ρHammer — full text (HTML)](https://arxiv.org/html/2510.16544v1)
