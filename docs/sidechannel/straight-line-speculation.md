# Straight-Line Speculation (SLS)

> An Arm processor may speculatively execute the instructions that lie *linearly after* an unconditional change in control flow (RET, BR, BLR, ERET, exception-generating instructions) before the real target is resolved; if a Spectre revelation gadget sits there, secrets leak through cache timing. Arm assigned CVE-2020-13844.

## Mechanism

!!! note "Why execution runs straight past an unconditional branch"
    The Arm architecture deliberately leaves most instructions free to be
    speculated so implementations can maximize performance. For an
    *unconditional* control-flow change, the next architectural instruction is
    *not* the one following it in memory — yet the front-end may not yet know the
    real target. Following the Google SafeSide research, Arm documents that a
    core can **speculatively execute the instructions immediately following**
    such a transfer: unconditional direct branches (`B`, `BL`), unconditional
    indirect branches (`BR`, `BLR`), function returns (`RET`), exception returns
    (`ERET`), and exception-generating instructions (`SVC`, `HVC`, `SMC`,
    `UNDEF`, `BRK`). Arm calls this **straight-line speculation** and allocated
    **CVE-2020-13844**. The boundary breaks when this fall-through code is a
    *Spectre revelation gadget*: a sequence that loads adversary-influenced data
    and uses it to index memory, leaving cache state "indicative of secrets"
    that timing analysis can recover. Unlike Spectre v1/v2 this needs no
    misprediction of a *condition* or *target* — the leak rides on plain
    sequential fetch past a transfer that should have redirected control.

## Walkthrough

The hazard is purely about what physically follows a transfer in memory.

??? example "Return into a revelation gadget (from the Arm whitepaper)"
    Arm's illustrative kernel case: a routine returns to its caller while
    general-purpose registers still hold EL0 (user) controlled data:

    ```
        RET
        LDR  Xa, [Xb]        ; Xb is user-controlled
        AND  Xa, Xa, #0xFFFF
        LDR  Xc, [Xd, Xa]    ; Xd user-controlled -> secret-dependent access
    ```

    Architecturally control leaves at `RET`; speculatively the core may run the
    `LDR`/`AND`/`LDR` sequence, and an EL0 attacker choosing `Xb`/`Xd` turns it
    into a cache-timing oracle on kernel memory. The same shape applies after
    `BLR` (indirect call) where the load `past` the call executes before the
    callee address resolves.

!!! warning "Conceptual only"
    Such gadgets are expected to be rare and hard to exploit, and some were
    already removed by Spectre v1 hardening. This entry stays at the level of
    *why* the speculation window exists — not how to locate or chain a working
    gadget.

## Detection

- **Static / binary analysis.** Scan compiled images for loads or
  secret-dependent memory accesses placed immediately after `RET`, `BR`, `BLR`,
  or `ERET` without an intervening speculation barrier — the structural
  signature of an SLS-exposed gadget. Verifying that hot binaries were built
  with `-mharden-sls` is the practical "are we covered" check.
- **Limited runtime signal.** SLS shares the end channel with other Spectre
  variants (cache timing), so host detection relies on the same noisy
  cache-side-channel heuristics rather than an SLS-specific telemetry source;
  the durable control is build-time hardening, not runtime alerting.

## Mitigation

- **Speculation barriers after transfers.** Arm recommends placing an `SB`
  (Armv8.0-SB) or a `DSB`+`ISB` sequence immediately after `RET`/`BR`/`ERET`
  where threat modelling requires it. Because execution is not expected to
  fall through, the barrier is usually *not* architecturally executed and costs
  only code density.
- **Compiler hardening.** GCC and LLVM added `-mharden-sls=` (e.g.
  `all`, `retbr`, `blr`) to automatically insert these barriers; `BLR` may be
  rewritten as a `BL`+`BR` thunk followed by a barrier.
- **Scope.** Arm found no demonstrable SLS past `B`/`BL` and considers
  `UNDEF`/`BRK` non-issues. Apply selectively per threat model to limit code
  bloat.

## References

- [Arm Whitepaper: Straight-line Speculation, v1.0, June 2020 (PDF)](https://developer.arm.com/-/media/Arm%20Developer%20Community/PDF/Security%20Update%2008%20June%202020/Straight-line_Speculation-v1.0.pdf)
- [CVE-2020-13844 (Ubuntu Security tracker)](https://people.canonical.com/~ubuntu-security/cve/CVE-2020-13844)
