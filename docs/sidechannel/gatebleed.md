# GATEBLEED

> Exploit aggressive power-gating of an on-core accelerator (Intel AMX): waking a gated unit costs thousands of cycles, so the wake-up latency leaks whether—and how recently—the accelerator was used, enabling AI membership-inference and a covert channel.

## Mechanism

!!! note "Why it works"
    To stay within power/thermal limits, the CPU **power-gates** idle on-core
    accelerators such as **Intel AMX** (Advanced Matrix Extensions, introduced on
    4th-gen Xeon Scalable). When an accelerator is powered off, the **first**
    instruction that uses it pays a large **wake-up latency**; once warm,
    subsequent uses are fast. The latency is therefore a function of the
    **reuse distance** — how recently the unit was last used.

    The leak/transmit/decode invariant:

    - **Leak:** the attacker issues a single AMX instruction and times it. A
      **long** latency (reported up to ~20,000 cycles) means the unit was gated
      (not recently used); a **short** latency means another context used it
      recently and kept it warm.
    - **Transmit/decode:** this reuse-distance timing is a side channel into a
      co-located victim's accelerator usage, and a covert channel between
      cooperating processes that toggle the gate on/off.

    Because many ML models (Transformers, CNNs, MoE routers) make
    **data-dependent decisions** about whether to run heavy accelerator math
    (confidence thresholds, routing logits, early-exit), the accelerator's
    on/off pattern correlates with private inputs — yielding **membership
    inference** purely from timing, with no access to model outputs.

## Walkthrough

The probe times one AMX op to read the gate state (conceptual):

```c
// Conceptual GATEBLEED probe: time a single AMX instruction.
static inline uint64_t amx_probe(void) {
    uint64_t t0 = rdtscp();
    // one AMX tile op (e.g. TDPBSSD) — slow if the unit was power-gated:
    asm volatile("tdpbssd %%tmm1, %%tmm2, %%tmm3" ::: );
    return rdtscp() - t0;
}
// LONG  latency => AMX was gated (victim did NOT recently use it)
// SHORT latency => AMX warm (victim/co-process recently used it)
```

Repeated probing around a victim inference recovers the victim's data-dependent
accelerator-usage trace; correlating with known inputs yields membership /
routing inference (the paper reports ~81% membership-inference accuracy on an
AMX-optimized transformer).

??? example "Expected latency separation (conceptual)"
    ```text
    gated (cold) AMX op : up to ~20,000 cycles
    warm AMX op         : a few hundred cycles
    long/short trace -> victim's data-dependent accelerator usage
    ```

## Mitigation

- Disable/avoid aggressive accelerator power-gating for security-sensitive
  workloads, or keep the unit warm regardless of data (constant accelerator use).
- Make ML control flow input-independent (no data-dependent early-exit/routing on
  shared hardware); isolate accelerators across tenants.

## References

- [GATEBLEED: Exploiting On-Core Accelerator Power Gating ... (arXiv 2507.17033)](https://arxiv.org/abs/2507.17033)
- [GateBleed — MICRO 2025, ACM DL](https://dl.acm.org/doi/full/10.1145/3725843.3756097)
