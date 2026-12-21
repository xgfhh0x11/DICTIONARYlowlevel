# Collide+Power

> A generic software-based power side channel that leaks inaccessible data by colliding attacker and victim values in a shared CPU buffer and measuring the resulting power.

## Mechanism

When a storage element (cache line, fill buffer) is overwritten, the power consumed depends on the *combination* of the old and new contents — essentially the Hamming distance between them. Fewer flipped bits, less power. Collide+Power (Graz/CISPA, USENIX Security 2023; CVE-2023-20583) forces attacker-controlled data and otherwise-inaccessible victim data to *collide* in the same microarchitectural element, so the measured power depends on both operands.

!!! note
    Collide+Power is a leakage *amplifier*, not a specific disclosure bug. By varying the attacker's value and watching the power-correlated signal, the attacker solves for the victim bits. Any signal that tracks power works — the software-exposed RAPL energy interface where available, or, where RAPL is restricted, throttling-induced timing variation (power converted to time). Confirmed across Intel, AMD, and ARM.

## Walkthrough

1. **Collide.** Repeatedly load chosen attacker data into a shared buffer/cache line, then trigger the victim (or co-located) data to overwrite the same element.
2. **Measure.** For each candidate attacker value, read a power-correlated signal: RAPL energy counters, or throttling-correlated timing where RAPL is locked down.
3. **Average.** Repeat many times to pull the data-dependent (Hamming-distance) component out of noise.
4. **Solve.** Recover the victim data bit by bit.

!!! warning
    End-to-end leakage is slow. The authors report differential-style recovery on the order of hours per secret (roughly 4–5 hours for a credit-card-number-sized value in their setup).

## Detection

High-rate access to RAPL/power interfaces, or sustained throttling-correlated timing loops, are weak host-side signals.

## Mitigation

Restrict unprivileged access to RAPL/power-measurement interfaces (the primary deployed mitigation); fuzz/quantize reported power; reduce throttling observability. Cannot be fully eliminated — it stems from fundamental CMOS power behavior.

## References

- [Collide+Power (CISPA project page)](https://cispa.de/en/collideandpower)
- [Collide+Power: Leaking Inaccessible Data with Software-based Power Side Channels (publication page)](https://martinschwarzl.at/publications/kogler-2023-collide/)
