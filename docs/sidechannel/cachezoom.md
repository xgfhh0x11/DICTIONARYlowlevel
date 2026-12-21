# CacheZoom

> A high-resolution L1 Prime+Probe channel against Intel SGX that tracks nearly every enclave memory access, recovering AES keys from ~10 measurements.

## Mechanism

Under the SGX threat model the OS is untrusted, and CacheZoom (Moghimi, Irazoqui, Eisenbarth, CHES '17) weaponizes exactly that. The attacker controls scheduling and interrupts, so it can preempt the victim enclave after only a handful of memory accesses and run `PRIME+PROBE` on the private L1 cache they share with the enclave on the same physical core.

!!! note
    Ordinary cross-core cache attacks resolve victim activity coarsely because the victim runs uninterrupted between probes. CacheZoom *amplifies* an L1 attack: by interrupting the enclave at near-instruction granularity, every Prime+Probe round resolves only a few accesses. Spatial resolution stays at the 64-byte line / cache-set level, but temporal resolution becomes effectively per-instruction.

## Walkthrough

1. **Co-locate.** Pin attacker and victim enclave to the same physical core so they share the L1.
2. **Arm preemption.** Program the local APIC timer (or other high-frequency interrupt) to fire after very few enclave accesses.
3. **Prime.** Fill the L1 sets with attacker data.
4. **Step.** Resume the enclave for a tiny slice, then take the interrupt (AEX).
5. **Probe.** Re-access each set, timing with `rdtsc`; sets that are now slow were touched by the enclave.
6. **Reassemble.** Concatenate per-interrupt set traces into a high-resolution access trace, then map AES T-table set accesses to key-dependent indices.

The authors recover an AES key with as few as ~10 measurements, defeating prefetch-based countermeasures.

## Detection

Anomalously high enclave AEX / interrupt rates are a strong indicator; later defenses (T-SGX, Déjà Vu) detect abnormal preemption or transaction-abort frequency.

## Mitigation

Constant-time, cache-access-oblivious crypto; cache partitioning; enclave-side detection of frequent preemption. Not fixable in microcode — it is outside SGX's stated threat model.

## References

- [CacheZoom: How SGX Amplifies The Power of Cache Attacks (arXiv:1703.06986)](https://arxiv.org/abs/1703.06986)
- [CacheZoom (IACR ePrint 2017/618)](https://eprint.iacr.org/2017/618.pdf)
