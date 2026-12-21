# SMASH

> Synchronizing a many-sided hammering pattern with the memory controller's refresh (REF) commands so that in-DRAM TRR consistently samples the wrong rows — achieved entirely from JavaScript.

## Mechanism

!!! note
    In-DRAM Target Row Refresh (TRR) has a **sampler** that detects frequently
    activated aggressor rows and an **inhibitor** that refreshes likely victims on
    each REF command. The sampler can only track a limited number of aggressors
    per refresh interval. SMASH's insight is that bit flips need not just *many*
    aggressors but correct **scheduling**: arrange accesses so the sampler keeps
    sampling the *same* rows, leaving the other aggressors free to hammer. SMASH
    does this from JavaScript — with no `clflush` and no guaranteed contiguous
    memory — by synchronizing its self-evicting access pattern with the memory
    controller's per-row REF commands, which arrive every `tREFI ≈ 7.8 µs` on
    DDR4.

The pattern is decomposed into double-sided aggressor pairs found via **slice
coloring** (exploiting slice-collision timing, amplified to tolerate jittery JS
timers). Synchronization is the crux: if the pattern runs too fast relative to
the refresh, no flips occur.

## Walkthrough

SMASH builds an 18-sided pattern (a "16-assisted double-sided" pattern) out of
double-sided pairs plus dummy accesses and cache hits, then tunes its timing to
the refresh:

- **Hard synchronization** (native): insert NOPs in front of the pattern so each
  iteration time `t` divides `tREFI`. Flips appear only when `t` (or `2t`)
  divides `tREFI`; if `tREFI / t > 5`, the pattern is too fast and no flips occur.
- **Soft synchronization** (JS): replace NOPs with XOR loops and distribute cache
  hits so a single NOP-gap is left for the controller to opportunistically issue
  REF — avoiding the need to know the exact NOP count.

```text
self-evicting pattern (reduced associativity W=3 on a 16-way LLC):
  [ double-sided pair ] [ 8 pairs of dummies ] [ 26 hits ]  x repeat
  -> aligned so REF lands on the intended gap each interval
```

??? example "Reported setup and result"
    - Test machine: Intel i7-7700K (Kaby Lake), 16-way LLC; DDR4 from two vendors.
    - Coloring: 5 random huge pages, 4 congruent addresses each (20 total);
      searches 8 valid color permutations among 8^5 = 32768; profiles 500 huge
      pages backing the ArrayBuffer; relies on transparent huge pages.
    - End-to-end: fully compromises Firefox in ~15 minutes on average with no
      software bug; ~1 minute initialization.

## Mitigation

SMASH bypasses deployed in-DRAM TRR, so it motivated stronger, controller-level
refresh-management schemes. Removing transparent huge pages and reducing
timer/eviction precision in browsers raises the cost of the JavaScript variant.

## References

- [SMASH: Synchronized Many-sided Rowhammer Attacks from JavaScript (USENIX Security 2021, PDF)](https://www.usenix.org/system/files/sec21-de-ridder.pdf)
- [SMASH (USENIX presentation page)](https://www.usenix.org/conference/usenixsecurity21/presentation/ridder)
