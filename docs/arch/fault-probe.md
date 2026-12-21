# FAULT+PROBE

> A generic Rowhammer-based bit-recovery attack that uses directional bit flips as a *probe* into a victim's secret, reading out bit values from behavioural side effects rather than corrupting integrity.

## Mechanism

!!! note "Rowhammer as a measurement, not a corruption"
    Conventional Rowhammer attacks aim to *change* a target value (a PTE, a key
    bit) to escalate privilege. FAULT+PROBE inverts the goal: it uses Rowhammer's
    ability to flip a bit in a **known direction** (e.g. only 1->0 at a given
    cell) as a way to *read* an unknown bit. Because a directional flip only takes
    effect if the underlying bit is in the flippable state, observing whether the
    victim's behaviour changes after a hammer tells you what the secret bit was.

    This reframes Rowhammer as **statistical fault analysis (SFA)**: profile the
    DRAM offline to find cells that flip in a known direction, align a secret bit
    onto such a cell, hammer, and then *probe* the victim's observable behaviour
    (e.g. signing throughput) to decode the bit. Crucially, it can defeat
    **verify-after-sign** fault checks by injecting directional faults at key
    positions and reading the outcome rather than relying on a faulty output.

It builds on [Rowhammer](rowhammer.md) and [memory templating](memory-templating.md)
to enumerate directional-flip cells, and pairs them with a behavioural oracle.

## Walkthrough

**1. Offline profiling.** Template the victim's memory region to map which cells
flip and in which direction; pick cells that overlap secret-bearing bits.

```text
profile: for each cell c -> {flip_direction, reliability}
keep cells with high reliability and a usable direction
```

**2. Online probing.** Repeatedly induce a directional fault at a target bit and
observe a side-information channel (e.g. the signature-generation rate):

```text
hammer(target_bit)
observe signing rate / behaviour
if behaviour changed -> bit was in flippable state (decode value)
else                 -> bit was already in target state
```

**3. Decode the secret.** Iterate across bit positions to reconstruct the secret
(e.g. a private key) one bit at a time from the directional-flip responses.

!!! warning "Bypasses output-integrity checks"
    Because FAULT+PROBE decodes from *behaviour* (timing/throughput) rather than
    a corrupted output, a verify-after-sign check that suppresses faulty
    signatures does not stop the leak — the act of suppressing is itself the
    observable signal.

The technique was disclosed to wolfSSL (CVE-2024-5288), fixed in 5.7.2.

## Mitigation

- **Constant-behaviour fault handling**: do not let fault detection change timing
  or throughput in a secret-dependent way.
- **Refresh-rate increase / TRR** to deny reliable directional flips.
- **Masking / redundant computation** so a single directional flip is not a
  one-bit oracle on the secret.

## References

- Derya, Tol, Sunar. *FAULT+PROBE: A Generic Rowhammer-based Bit Recovery Attack.* AsiaCCS 2025 — <https://arxiv.org/abs/2406.06943>
- *FAULT+PROBE* (ACM AsiaCCS) — <https://dl.acm.org/doi/10.1145/3708821.3733868>
