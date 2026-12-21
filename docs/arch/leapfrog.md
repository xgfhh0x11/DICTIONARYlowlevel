# LeapFrog

> Use Rowhammer to flip bits in a *saved return address* on the stack, repositioning where a function returns so execution **skips** a security-critical code region — an authentication check, an encryption round, or protocol padding.

## Mechanism

!!! note "A bit flip in a saved PC is an instruction-skip primitive"
    Rowhammer's textbook targets are data and page tables. LeapFrog instead targets
    the **Program Counter value while it is stored in memory** — most often a
    **return address** pushed onto the user or kernel stack during a call. If the
    attacker flips a bit in that saved return address, the function returns to a
    *different* location. Choosing the flip so the new target lands just **past** a
    security-critical pattern makes the CPU effectively **skip** that code on
    return.

    This is a Rowhammer-induced **control-flow fault** rather than a data
    corruption: the skipped region might be the comparison that validates a
    password, a round of a cipher, or a padding check in a protocol. A "LeapFrog
    gadget" is any victim code that (a) stores the PC to a hammerable memory
    location and (b) has a security-critical pattern that a small return-address
    displacement can jump over.

It builds on [Rowhammer](rowhammer.md) + [memory templating](memory-templating.md)
and is conceptually adjacent to [FAULT+PROBE](fault-probe.md) (both repurpose
directional flips for control rather than mere corruption).

## Walkthrough

**1. Find LeapFrog gadgets.** Systematically scan victim code for places where the
PC/return address is spilled to a flippable stack location and a single
small displacement skips a critical check.

```text
gadget search:
  locate saved return addresses on the stack
  find flips that shift return target past a security-critical block
  rank by reliability + which check gets skipped
```

**2. Template and align.** Profile DRAM for a cell whose directional flip yields
the needed bit change in the saved return address; arrange the stack frame so the
return address lands on that cell.

**3. Hammer at the right moment.** Trigger the victim, hammer to flip the saved
return address, and let the function return past the bypassed code.

??? example "Demonstrated targets (EuroS&P 2025)"
    ```text
    - TLS handshake client: induced instruction skip in the client app
    - OpenSSL: real-world code-in-the-wild instruction skip
    effect: return address repositioned -> security-critical pattern skipped
    ```

!!! warning "Timing/placement-sensitive, but high-impact"
    LeapFrog needs the right flippable cell aligned with a transiently-stored
    return address and a hammer timed to the vulnerable window. When it lands, the
    consequence is severe: a single flip can defeat an authentication or
    cryptographic step without ever touching the secret data.

## Detection

- ECC corrected-error events coinciding with control-flow anomalies.
- Stack canaries / return-address integrity checks tripping intermittently.

## Mitigation

- **Control-flow integrity / shadow stacks** detect a corrupted return target.
- **TRR / increased refresh / ECC** deny or correct the flips.
- **Redundant/duplicated critical checks** so a single skip does not bypass them.

## References

- Adiletta, Tol, Sunar. *LeapFrog: The Rowhammer Instruction Skip Attack.* IEEE EuroS&P 2025 — <https://arxiv.org/abs/2404.07878>
- *LeapFrog* (IEEE Xplore) — <https://ieeexplore.ieee.org/document/11129305/>
