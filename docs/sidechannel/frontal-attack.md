# Frontal Attack

> Leak control flow inside an SGX enclave by interrupting it instruction-by-instruction and timing how the CPU **frontend** fetches/issues instructions — distinguishing even instruction-wise identical branches.

## Mechanism

!!! note "Why it works"
    Some instructions' execution time depends on **which instructions precede and
    follow them and on their virtual addresses**, because of how the CPU
    **frontend** (fetch, predecode, and the instruction-issue path) handles them.
    A privileged adversary running an SGX enclave can **interrupt the enclave
    after every instruction** (single-stepping via APIC timer, as in SGX-Step)
    and measure the time to resume/retire that one instruction.

    The leak/transmit/decode invariant:

    - **Leak:** the per-instruction execution/interrupt timing correlates with
      the instruction's **alignment and frontend state**, which differs between
      the two sides of a branch.
    - **Transmit/decode:** by stepping the enclave and recording the timing of
      each executed instruction, the attacker reconstructs **which path a branch
      took** — even when both targets contain *identical* code, which defeated
      prior controlled-channel and branch-shadowing attacks.

    The OS-level capability to configure interrupts (required to single-step) is
    exactly the SGX threat model, making enclaves the natural target.

## Walkthrough

The attack combines precise single-stepping with timing of each step
(conceptual; real PoC builds on SGX-Step):

```c
// Conceptual Frontal loop: step the enclave, time each instruction.
// Real PoC: https://github.com/dn0sar/frontal_poc
setup_apic_timer(SINGLE_STEP_TICKS);     // interrupt after ~1 instruction
for (;;) {
    uint64_t t0 = rdtscp();
    eresume(enclave);                    // run one enclave instruction
    // AEX (asynchronous enclave exit) fires from the timer interrupt
    uint64_t t1 = rdtscp();
    record(step_index++, t1 - t0);       // timing depends on frontend/alignment
}
// Post-process the timing trace to classify the secret-dependent branch.
```

A statistical classifier over the per-instruction timings labels the taken side
of the target branch.

??? example "Expected timing classes (conceptual)"
    ```text
    branch side A : step timing distribution centered ~ Ta
    branch side B : step timing distribution centered ~ Tb  (Ta != Tb)
    classify per run -> secret-dependent control flow recovered
    ```

## Mitigation

- Align secret-dependent branches so both paths share identical frontend
  behavior; insert padding/alignment so timing does not depend on the taken side.
- Constant-time, branchless code for secret-dependent decisions.
- Deterministic-execution / interrupt-hardening SGX defenses that prevent
  reliable single-stepping.

## References

- [Frontal Attack: Leaking Control-Flow in SGX via the CPU Frontend (USENIX Security 2021)](https://www.usenix.org/conference/usenixsecurity21/presentation/puddu)
- [Frontal Attack paper PDF (arXiv 2005.11516)](https://arxiv.org/pdf/2005.11516)
