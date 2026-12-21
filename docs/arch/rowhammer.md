# Rowhammer

> Repeatedly activating a DRAM row leaks charge into physically adjacent rows, flipping bits the attacker never accessed and breaking memory isolation.

## Mechanism

!!! note
    DRAM stores each bit as charge in a capacitor; reading a row requires
    **activating** it (sense-amplify into the row buffer). Activating a row
    disturbs the charge in physically neighbouring rows. Each cell is refreshed
    only periodically (the standard DDR refresh window is ~64 ms). If an attacker
    can activate an *aggressor* row many tens of thousands of times within one
    refresh interval, the accumulated disturbance on an adjacent *victim* row
    leaks enough charge to flip one or more of its bits — even though the attacker
    never read or wrote the victim. This violates the assumption that memory you
    cannot address cannot be modified, and is the root of an entire family of
    fault attacks.

The original study (Kim et al., ISCA 2014) showed that ~139,000 activations
within a refresh interval were enough to induce flips on vulnerable modules, and
that more than 80% of the DDR3 modules tested from the three major vendors were
susceptible.

## Walkthrough

Classic native hammering reads two aggressor addresses and flushes them from the
cache each iteration, so every read reaches DRAM (a cached read would never
re-activate the row):

```asm
hammer:
    mov  (%rax), %r10      ; read aggressor row A
    mov  (%rbx), %r11      ; read aggressor row B
    clflush (%rax)         ; evict A from cache
    clflush (%rbx)         ; evict B from cache
    mfence                 ; order the flushes before next read
    jmp  hammer
```

For the disturbance to land on a chosen victim, both aggressors must lie in the
**same bank** as the victim but in different rows; that requires knowledge of the
DRAM address mapping and physical addresses (e.g. via `/proc/self/pagemap` or
huge pages). Sandwiching the victim between two aggressors (double-sided)
greatly increases flip yield versus hammering a single side.

??? example "Profiling output (conceptual)"
    A templating pass records each reproducible flip as an offset + direction:

    ```
    page 0x1a2000 offset 0x118 bit 3  1->0
    page 0x1a2000 offset 0x340 bit 6  0->1
    ...
    ```

## Detection

Hardware performance counters that expose DRAM activation rates, or
ECC-correctable-error storms, can reveal hammering. Memory-controller
mitigations (TRR, PARA, PRAC) log or rate-limit suspicious activation patterns.

## Mitigation

- **ECC** corrects single-bit flips (but multi-bit flips and ECC-aware attacks
  defeat it).
- **Increased refresh rate (2x)** shrinks the window — only a partial fix.
- **Target Row Refresh (TRR)** / **PARA** (probabilistic adjacent-row activation)
  refresh likely-victim rows; many TRR implementations were later bypassed by
  many-sided patterns.

## References

- [Flipping Bits in Memory Without Accessing Them: An Experimental Study of DRAM Disturbance Errors (Kim et al., ISCA 2014)](https://dl.acm.org/doi/10.1145/2678373.2665726)
- [Exploiting the DRAM rowhammer bug to gain kernel privileges (Google Project Zero)](https://projectzero.google/2015/03/exploiting-dram-rowhammer-bug-to-gain.html)
