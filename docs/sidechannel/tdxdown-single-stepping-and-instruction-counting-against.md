# TDXdown: Single-Stepping and Instruction Counting against Intel TDX

> Defeats Intel TDX's single-stepping countermeasure by deceiving the TDX module's time-based detection heuristic, and leaks instruction counts via a cache footprint in the prevention path (StumbleStepping).

## Mechanism

!!! note "Bug class / invariant"
    Intel TDX runs a confidential VM (a "trust domain", TD) and includes a
    countermeasure meant to stop a malicious hypervisor from single-stepping the
    TD with APIC-timer interrupts (the SGX-Step-style primitive). The intended
    invariant: the host cannot reliably advance the TD one instruction at a time.
    TDXdown breaks this in two ways. (1) The TDX module's single-step *detection*
    relies on a heuristic over elapsed processing time; by manipulating the
    apparent elapsed time the attacker convinces the module no single-step
    occurred, re-enabling reliable single-stepping. (2) The *prevention* mode
    that batches instruction execution is itself a side channel: each time the
    module re-enters the TD, the context switch leaves a cache footprint, so
    counting re-entries leaks the **number of instructions executed**
    (StumbleStepping) — an instruction-count oracle without true single-stepping.

## Walkthrough

High-level, from the CCS 2024 paper (Intel notified; mitigations in progress):

1. The malicious hypervisor schedules APIC-timer interrupts to interrupt the TD,
   then defeats the time-based detection heuristic so steps are not flagged.
2. With reliable single-stepping restored, it aligns interrupts to instruction
   boundaries and combines them with a microarchitectural oracle (e.g. cache)
   to recover secret-dependent control flow.
3. Alternatively, StumbleStepping counts TD re-entries via their cache footprint
   to infer how many instructions ran between events — enough to attack
   secret-dependent branch counts.
4. The authors demonstrate end-to-end leakage against wolfSSL and OpenSSL ECDSA.

## Detection

- Inside the TD this is largely invisible; the adversary is the host, so
  defense is about TCB attestation and platform configuration, not guest logs.
- Use TDX remote attestation to confirm a TDX module version that includes the
  single-stepping countermeasure fix.
- Operators can watch for abnormally high rates of TD exits / timer-interrupt
  injection from the VMM toward a specific TD as a coarse indicator.

## Mitigation

- Update the TDX module: Intel is providing a countermeasure against
  single-stepping for module versions after 1.5.0.6. Verify the deployed module
  version via attestation.
- Note Intel stated it will **not** mitigate instruction-counting
  (StumbleStepping) at the module level — defense for that relies on
  constant-time / data-oblivious code inside the TD (no secret-dependent
  instruction counts or branches).
- Write enclave/TD crypto to be data-oblivious; prefer libraries hardened
  against single-stepping oracles.

## References

- [TDXdown project page (University of Lübeck)](https://uzl-its.github.io/tdxdown/)
- [TDXdown paper (CCS 2024, ACM)](https://dl.acm.org/doi/pdf/10.1145/3658644.3690230)
