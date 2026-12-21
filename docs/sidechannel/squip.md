# SQUIP (CVE-2021-46778)

> Scheduler Queue Usage via Interference Probing: on AMD Zen 2/Zen 3 (and Apple M1), each execution unit has its own scheduler queue, so an SMT sibling can prime-and-probe a specific queue's occupancy and learn which instruction types a co-located victim is running — enough to recover RSA-4096 keys.

## Mechanism

!!! note "Why per-execution-unit scheduler queues leak"
    A superscalar core decodes instructions into micro-ops (µops) and dispatches
    them through **scheduler queues** to execution units (ALUs, AGUs, BRUs).
    Intel cores use a single unified scheduler, so its contention carries the
    same information as reorder-buffer contention and reveals nothing about the
    *type* of instruction. AMD Zen 2 and Zen 3 (and the Apple M1) instead use
    **separate scheduler queues per execution unit** — e.g. Zen 2 has queues
    ALQ0–ALQ3 (16 entries) for each ALU; Zen 3 pairs an ALU with an AGU/BRU
    (24 entries). When one queue fills, the back-end stalls and front-end
    dispatch is delayed. The security boundary breaks because, under
    **simultaneous multithreading (SMT)**, the two logical threads of a core
    *share* these queues (competitively on Zen 2, watermarked on Zen 3). An
    attacker thread that repeatedly fills a chosen ALU's queue measures, via the
    resulting stall, exactly how many entries the *sibling* thread is using in
    **that specific queue** — a per-instruction-type occupancy oracle that
    single-scheduler designs do not expose.

## Walkthrough

The attack builds a Prime+Probe-style primitive on a scheduler queue rather
than a cache set (see [Prime+Probe](prime-probe.md)).

1. **Calibrate queue capacity.** The attacker issues a dependency chain of
   identical ALU µops (e.g. `imul`) preceded by a long-latency operation that
   stalls dispatch, then counts how many µops fit before a steep latency jump.
   On Zen 3 the jump appears near 22–24 multiplications, matching the documented
   24-entry ALU1 queue.

2. **Measure occupancy.** The stall is observed either with a performance
   counter (Zen 3 exposes `IntSch1TokenStall`, which counts cycles where µops
   could not be dispatched for lack of free queue entries) or, without
   privileges, with unserialized timer reads of the probe latency.

??? example "Cross-SMT leakage and RSA recovery"
    Running an empty loop on the sibling thread already shifts the Zen 3
    threshold (fewer entries available per thread), confirming the queue is
    shared across SMT. Pointed at an mbedTLS RSA signing service on the sibling
    thread, the per-queue occupancy trace distinguishes the multiply/square
    pattern of modular exponentiation. The paper reports recovering full
    **RSA-4096** keys from ~50,500 traces with single-digit average bit errors
    (cross-process) and <18 (cross-VM). As a covert channel it reaches
    **2.70 Mbit/s** cross-process and **0.89 Mbit/s** cross-VM at <1% error.

!!! warning "SMT co-location was assumed safe on AMD"
    SQUIP is dangerous precisely because co-locating untrusted workloads on the
    two SMT threads of one AMD core was still considered an acceptable
    deployment model. The channel sees instruction-*type* activity, not just
    memory accesses.

## Detection

- **Performance counters.** Sustained, structured activity on scheduler-stall
  counters (e.g. Zen 3 `IntSch1TokenStall`) from a userspace thread, especially
  one pinned to an SMT sibling of a crypto workload, is anomalous. EDR/host
  telemetry can flag unprivileged processes repeatedly sampling PMU or executing
  tight dependency chains of a single µop type.
- **Scheduling anomalies.** A tenant process that aggressively pins itself to
  specific logical cores to stay co-resident with a victim is a behavioral
  signal.

## Mitigation

- **CVE-2021-46778 / AMD acknowledgement.** Reported to AMD on 15 Dec 2021;
  AMD reserved the CVE. AMD's guidance treats this as another reason to avoid
  cross-domain SMT co-location.
- **Disable SMT** on hosts that co-locate mutually distrusting tenants, or
  **schedule only same-trust-domain threads** on sibling logical cores
  (core-isolation / gang scheduling).
- **Restrict PMU access** for untrusted code, raising the cost of the
  performance-counter variant (the timing variant still works, so this is
  partial).
- **Constant-time discipline is insufficient** on its own here, since the leak
  is on instruction-mix occupancy; pair it with co-location controls.

## References

- [SQUIP: Exploiting the Scheduler Queue Contention Side Channel (IEEE S&P 2023, PDF)](https://stefangast.eu/papers/squip.pdf)
- [CVE-2021-46778 (SentinelOne vulnerability DB)](https://www.sentinelone.com/vulnerability-database/cve-2021-46778/)
