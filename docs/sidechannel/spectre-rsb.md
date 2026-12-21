# Spectre-RSB

> Hijack speculative **return** prediction by manipulating the Return Stack Buffer (RSB) — the hardware stack of return addresses — so a `ret` transiently jumps to an attacker-chosen gadget instead of its real caller.

## Mechanism

!!! note
    The **Return Stack Buffer (RSB)** is a small, fixed-depth hardware stack
    that predicts return targets. On every `call` the CPU **pushes** the return
    address onto the RSB; on every `ret` it **pops** the top entry and
    speculatively resumes there, hiding the latency of loading the return
    address from the architectural stack. The invariant Spectre-RSB abuses:
    the RSB's prediction can be made to **disagree with the real return
    address on the program stack**. If the attacker controls the RSB top — by
    overfilling it with chosen "return" targets, or by causing an **underflow**
    where the RSB runs dry and the `ret` falls back to another predictor (e.g.
    the BTB) — then the `ret` speculatively transfers control to a Spectre
    gadget while the architectural state is still being resolved. Because the
    misprediction originates from the *return* predictor, not the conditional
    or indirect-branch predictors, mitigations aimed at those (retpoline, plain
    IBRS) do not necessarily cover it.

## Walkthrough

The two canonical primitives are **RSB poisoning** (overfill) and **RSB
underflow**.

1. **Poison the RSB.** Execute a sequence of `call`s whose pushed return
   addresses point at a chosen gadget, without the matching `ret`s that would
   pop them — so the RSB top now holds attacker-controlled targets:

```asm
; Conceptual RSB poisoning: push a gadget address onto the RSB,
; then divert architectural flow so the real return differs.
    call  set_rsb_entry      ; pushes &after_call onto the RSB
set_rsb_entry:
    lea   rax, [rip+gadget]  ; overwrite the on-stack return address
    mov   [rsp], rax         ; architectural return now goes to `gadget`...
    ret                      ; ...but RSB still predicts &after_call (transient)
after_call:
    ; transient execution runs here from the RSB prediction
```

2. **Or force underflow.** After enough `ret`s with an empty RSB (e.g. across a
   deep call chain or a context switch), the next `ret` has no RSB entry and
   falls through to the BTB / default prediction, which the attacker has
   separately poisoned.

3. **Transient gadget runs.** During the window before the real return address
   is verified, the speculatively-executed gadget reads a secret and encodes it
   into the cache.

4. **Recover** the secret with [flush-reload](flush-reload.md) or
   [prime-probe](prime-probe.md).

??? example "Expected behavior"
    ```
    Root cause:    Return Stack Buffer (RSB) return-address predictor
    Primitives:    RSB poisoning (overfill)  |  RSB underflow -> BTB fallback
    Trigger sites: deep call chains, context switches, mismatched call/ret
    Bypasses:      retpoline and IBRS do not by themselves protect returns
    Leak channel:  cache (Flush+Reload / Prime+Probe)
    ```

!!! warning
    RSB state can persist across a context switch, so a `ret` in a higher-
    privilege context may consume entries an attacker pushed earlier. This is
    why an explicit RSB-refill step is needed at trust boundaries.

## Detection

The misprediction is invisible architecturally. Performance counters for
mispredicted returns or RSB-related events can flag anomalous behaviour on a
monitored core, but this is coarse; mitigation is preventive.

## Mitigation

**RSB stuffing / refilling**: on context switch (and on `vmexit`), the kernel
fills the RSB with benign "dummy" return addresses pointing at a safe capture
loop, so attacker-controlled entries cannot persist into the victim's
execution and underflow falls into harmless code. See
[rsb-poisoning](rsb-poisoning.md) for the deeper-pipeline successors
([retbleed](retbleed.md), [inception](inception.md)) and
[retpoline](../mitigation/retpoline.md) for the indirect-branch counterpart.

## References

- [Spectre Returns! Speculation Attacks using the Return Stack Buffer (Koruyeh et al., WOOT 2018)](https://www.cs.ucr.edu/~nael/pubs/woot18.pdf)
- [ret2spec: Speculative Execution Using Return Stack Buffers (Maisuradze & Rossow, CCS 2018)](https://arxiv.org/pdf/1807.10364)
- [A Systematic Evaluation of Transient Execution Attacks and Defenses (Canella et al., USENIX Security 2019)](https://arxiv.org/pdf/1811.05441)
