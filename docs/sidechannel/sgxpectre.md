# SgxPectre

> A Spectre-style transient-execution attack that poisons branch predictors from outside an SGX enclave to leak enclave secrets, including register state, via a cache covert channel.

## Mechanism

!!! note "Bug class / invariant"
    SGX's threat model trusts only code *inside* the enclave and assumes the surrounding OS
    and processes cannot read enclave memory. SgxPectre breaks this by attacking the
    micro-architecture rather than the architecture. The branch prediction structures —
    Branch Target Buffer (BTB), Return Stack Buffer (RSB), and Pattern History Table (PHT) —
    are **not flushed or isolated when control enters an enclave**. Because predictor state
    is shared across the enclave boundary, untrusted code can pre-train these structures so
    that, once inside the enclave, indirect/conditional branches *speculatively* divert to an
    attacker-chosen "Spectre gadget." During that transient window the gadget reads enclave
    memory or leftover register values and encodes them into the data cache. The architectural
    result is rolled back, but the cache footprint persists, and the attacker — who shares the
    cache — recovers the secret. The invariant that fails is **predictor isolation across a
    privilege/trust transition**: SGX never promised speculation would respect its boundary.

## Walkthrough

High-level reproduction from Chen et al., "SgxPectre Attacks" (EuroS&P 2019).

!!! warning "Conceptual only"
    The published research relied on specific enclave code patterns and SDK-generated
    sequences. The steps below are the logical attack shape, not a turnkey exploit.

1. **Find a gadget in the enclave.** Locate (or rely on SDK-emitted) code where an indirect
   branch or a conditional path leads to a load whose address depends on enclave-controlled
   data — a sequence that, if speculatively reached, touches secret-dependent memory.
2. **Poison the predictor from outside.** From an untrusted process, execute branches at
   virtual addresses that alias the in-enclave branch, training the BTB/PHT/RSB toward the
   gadget.

   ```text
   # representative logical flow, not runnable
   train_branch_predictor(target = gadget_addr_in_enclave)
   prime_probe_buffer()        # set up the cache covert channel
   ECALL enclave()             # enter; enclave branch mispredicts into the gadget
   reload_and_time_buffer()    # read which line was touched -> secret byte
   ```

3. **Enter the enclave.** On `EENTER`/`ERESUME`, the targeted branch consults the poisoned
   predictor and speculatively executes the gadget before the true target resolves.
4. **Leak via cache.** The transient gadget loads `array[secret * stride]`; the attacker then
   times reloads of `array` from outside the enclave to learn which line was cached, yielding
   the secret. Repeating recovers memory contents and even values left in registers/SSA.

The paper showed recovery of enclave memory and the enclave's sealing/attestation-relevant
secrets, undermining SGX confidentiality and remote attestation guarantees.

## Detection

- **Anomalous branch-misprediction and cache-miss patterns** on cores running enclaves;
  performance-counter monitoring (where permitted) can reveal heavy mistraining and
  Flush+Reload-style probing adjacent to enclave entry/exit.
- **High-frequency ECALL/OCALL churn** paired with cache-timing loops in the host process.
- **Attestation/version checks.** A platform reporting un-patched microcode (no
  IBRS/IBPB/STIBP) when running confidential workloads is itself the signal; remote
  attestation can flag CPUSVN/microcode below the patched baseline.
- Because the leak is micro-architectural, host EDR cannot see the data flow directly —
  detection leans on behavioral anomalies (tight timing loops, predictor mistraining) and on
  attestation of patch level rather than payload inspection.

## Mitigation

- **Microcode + Spectre v2 defenses:** IBRS, IBPB (issued on enclave entry to flush indirect
  predictors), and STIBP, delivered via Intel microcode updates, blunt cross-boundary BTB
  poisoning.
- **Retpoline / serialized indirect branches** and SDK recompilation that scrubs registers and
  inserts `lfence` on enclave entry, removing easily-poisoned indirect branches and leftover
  register state.
- **Updated SGX SDK/PSW** that clears and serializes predictor-sensitive sequences on
  `EENTER`/`ERESUME`.
- **Raise the attestation baseline (CPUSVN/microcode)** so relying parties refuse enclaves on
  unpatched silicon.

## References

- [SgxPectre Attacks: Stealing Intel Secrets from SGX Enclaves via Speculative Execution (arXiv:1802.09085)](https://arxiv.org/abs/1802.09085)
- [SgxPectre (EuroS&P 2019 paper PDF)](https://yinqian.org/papers/eurosp19.pdf)
- [OSUSecLab/SgxPectre GitHub repository](https://github.com/OSUSecLab/SgxPectre)
