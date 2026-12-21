# Nemesis

> Recover instruction-granular execution state from a hardware enclave (Intel SGX, Sancus) by measuring the **latency** with which a carefully timed interrupt is delivered — interrupts are held until instruction retirement, so the IRQ-to-handler delay leaks how long the interrupted instruction took.

## Mechanism

!!! note "Why it works"
    Modern CPUs do not service an interrupt the instant the IRQ line is asserted.
    To preserve precise architectural state, the interrupt is **deferred until the
    currently executing instruction retires** — the same retirement-ordering
    behavior that Meltdown abuses. Nemesis turns this into a timing oracle.

    A privileged adversary (the SGX threat model already grants the attacker the
    OS) arms a hardware timer to fire **inside** an enclave, then times how long it
    takes for the interrupt to actually reach the (untrusted) handler:

    - **Leak:** the measured IRQ latency includes the residual execution time of
      the instruction that was running when the timer fired. Multi-cycle
      instructions (e.g. a multiply, a cache-missing load) delay retirement and
      therefore delay interrupt delivery.
    - **Transmit/decode:** by single-stepping the enclave one instruction at a time
      and recording the interrupt latency of each step, the attacker reconstructs a
      per-instruction **timing trace**. Because latency correlates with the *type*
      and *microarchitectural state* of each instruction, the trace reveals
      secret-dependent control flow and operands.

    The leak is independent of speculation, so it spans "the whole computing
    spectrum, from small embedded sensor nodes to high-end commodity x86 hardware"
    — demonstrated on both Intel SGX and the Sancus embedded TEE.

## Walkthrough

Nemesis builds on the SGX-Step single-stepping framework: configure the local
APIC timer to interrupt the enclave after (approximately) one instruction, then
measure the interrupt latency around each Asynchronous Enclave Exit (AEX).

```c
// Conceptual Nemesis step: single-step the enclave and time IRQ delivery.
// Built on SGX-Step (https://github.com/jovanbulck/sgx-step).
apic_timer_oneshot(STEP_TICKS);      // arm APIC timer to fire mid-enclave

// On AEX, the SGX-Step IRQ handler runs. Nemesis records the timestamp
// captured *inside* the interrupt handler relative to when the timer fired:
uint64_t irq_latency = irq_handler_tsc - timer_arm_tsc;
log(step_index++, irq_latency);      // latency ~ residual exec time of the insn
```

The interrupt-latency trace separates instructions by their execution cost:

```text
step  insn (illustrative)     IRQ latency (cycles, relative)
----  --------------------    ------------------------------
 12   add  r0, r1, r2         low
 13   mul  r3, r0, r4         high   <- multi-cycle instruction stands out
 14   ld   r5, [r6]           high   <- cache-missing load
 15   nop                     low
```

A secret-dependent branch executes a different *sequence* of instruction types
on each side; the latency trace distinguishes the two paths even when prior
page-fault and branch-shadowing channels could not.

??? example "Reconstructing a secret-dependent branch"
    ```text
    secret bit = 0  ->  trace: [low, low, high, low]   (branch side A)
    secret bit = 1  ->  trace: [low, high, low, high]  (branch side B)
    classify each enclave run's latency trace -> recover secret control flow
    ```

!!! warning
    Nemesis requires the OS-level capability to deliver precise interrupts into
    the victim (the SGX adversary model) plus accurate timestamping. Outside that
    model — e.g. an enclave running on a CPU where the attacker cannot single-step
    — the channel does not apply.

## Mitigation

- **Constant-time / balanced code:** ensure both sides of a secret-dependent
  branch execute instruction sequences with identical latency profiles.
- **Interrupt hardening:** TEE designs that detect or prevent reliable
  single-stepping (e.g. AEX-notify, interrupt-rate monitoring) remove the
  measurement primitive.
- **Deterministic / constant-time interrupt latency** at the hardware level would
  close the root-cause channel but is not present on commodity CPUs.

## References

- [Nemesis: Studying Microarchitectural Timing Leaks in Rudimentary CPU Interrupt Logic (CCS 2018) — publication record](https://researchr.org/publication/BulckPS18)
- [Nemesis project repository (jovanbulck/nemesis)](https://github.com/jovanbulck/nemesis/blob/master/README.md)
- [SGX-Step single-stepping framework](https://github.com/jovanbulck/sgx-step)
