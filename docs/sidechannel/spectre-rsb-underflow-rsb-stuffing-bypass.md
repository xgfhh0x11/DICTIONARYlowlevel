# Spectre-RSB Underflow / RSB stuffing bypass

> Run the Return Stack Buffer dry so a `ret` underflows and falls back to a *different* predictor (the BTB) — sidestepping defenses that only refill or balance the RSB.

## Mechanism

!!! note
    The **Return Stack Buffer (RSB)** is a small, fixed-depth hardware stack of
    predicted return targets: every `call` pushes a return address, every `ret`
    pops one and speculatively resumes there. The invariant exploited here is
    what happens when the stack is **empty**. If a program performs more `ret`s
    than the RSB has entries — a deep call chain, a long return sequence, or a
    context switch that drained it — the next `ret` has *no* RSB entry to pop.
    On several microarchitectures the predictor does not stall; it **falls back
    to the Branch Target Buffer (BTB)** (or another generic indirect predictor)
    to guess the return target. Because the BTB is a same-/cross-address-space
    structure an attacker can train, an underflowing `ret` becomes effectively a
    poisonable indirect branch. The security consequence: a mitigation that only
    keeps the RSB *balanced* or refills it with benign entries can be bypassed
    if underflow still routes prediction through an attacker-controlled BTB,
    and an [indirect-branch-restricted-speculation](../mitigation/indirect-branch-restricted-speculation.md)
    or [retpoline](../mitigation/retpoline.md) policy that assumes `ret` is
    "safe" leaves the return path exposed.

## Walkthrough

This is a variant/edge case of [spectre-rsb](spectre-rsb.md) and
[ret2spec](spectre-rsb.md); the distinguishing primitive is **underflow → BTB
fallback** rather than overfill poisoning.

1. **Drain the RSB.** Either chain returns deeper than the RSB depth, or rely on
   a transition (context switch / `vmexit`) where the RSB was cleared or filled
   with attacker-irrelevant state.

2. **Train the fallback predictor.** Poison the BTB so the return site's
   *generic* indirect prediction points at a chosen Spectre gadget — the same
   training as [spectre-btb](spectre-btb.md).

??? example "Conceptual logical steps"
    ```text
    # imbalance: more rets than the RSB can hold
    deep_chain:  call deep_chain      ; N nested calls...
                 ...                  ; ...then N+ rets drains the RSB
    underflow:   ret                  ; RSB empty -> predictor consults BTB
                 ;  BTB was pre-trained -> transient jump to attacker gadget
    ```

3. **Transient gadget runs.** During the misprediction window the gadget reads a
   secret and encodes it into the cache.

4. **Recover** with [flush-reload](flush-reload.md) or [prime-probe](prime-probe.md).

!!! warning
    The reason this matters defensively: **RSB stuffing alone is not always
    sufficient**. Refilling the RSB with safe entries prevents *poisoned* RSB
    consumption, but on parts where underflow consults the BTB, the return path
    still needs BTB-class isolation (IBRS/eIBRS, IBPB at boundaries). This is the
    conceptual lineage that later hardened into [retbleed](retbleed.md) and
    [inception](inception.md).

## Detection

Architecturally invisible. On instrumented hosts, performance counters for
mispredicted returns (`BR_MISP_RETIRED.RET` / return-mispredict events) or RSB
under/overflow events on a monitored core can flag anomalous imbalanced
call/ret ratios, but signal is coarse and noisy; treat as preventive, not
detective. EDR has no reliable user-mode signal.

## Mitigation

- **RSB filling / stuffing** on context switch and `vmexit`
  ([rsb-stuffing-rsb-filling](../arch/rsb-stuffing-rsb-filling.md)) to stop
  consumption of poisoned or stale entries.
- **Combine with BTB-class controls** —
  [indirect-branch-restricted-speculation](../mitigation/indirect-branch-restricted-speculation.md)
  / enhanced IBRS and [indirect-branch-prediction-barrier](../mitigation/indirect-branch-prediction-barrier.md)
  at trust boundaries — because underflow can route through the BTB.
- **Return thunks** ([retbleed-return-thunk](../mitigation/retbleed-return-thunk.md))
  convert returns into a controlled, non-speculative sequence on affected parts.
- Keep CPU microcode and OS mitigations current.

## References

- [Spectre Returns! Speculation Attacks using the Return Stack Buffer (Koruyeh et al., WOOT 2018)](https://www.usenix.org/system/files/conference/woot18/woot18-paper-koruyeh.pdf)
- [ret2spec: Speculative Execution Using Return Stack Buffers (Maisuradze & Rossow, CCS 2018)](https://christian-rossow.de/publications/ret2spec-ccs2018.pdf)
- [Spectre Side Channels — The Linux Kernel documentation](https://docs.kernel.org/admin-guide/hw-vuln/spectre.html)
