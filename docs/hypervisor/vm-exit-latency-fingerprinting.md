# VM-exit latency fingerprinting

> Detecting a hypervisor by timing instructions that force a VM-exit (e.g. `CPUID`): the exit + handler + entry round-trip costs far more cycles than native execution, and the gap is hard for the hypervisor to fully hide.

## Mechanism

!!! note
    Some instructions are unconditionally (or by configuration) intercepted, so under
    virtualization they cause a VM-exit. `CPUID` is the canonical example. The
    invariant the detector relies on: a VM-exit must **save guest state, switch to the
    hypervisor, run the handler, and re-enter** — an architectural cost that cannot be
    fully erased. Natively `CPUID` is ~80–200 cycles; under a hypervisor the
    exit+handler+entry adds ~500–2,000+ cycles. By bracketing `CPUID` with `RDTSC` and
    comparing against a threshold, a guest can infer it is virtualized — a "red pill"
    timing oracle. The hypervisor can blunt this with
    [TSC offsetting](tsc-offset-tsc-scaling-emulation.md), but cumulative TSC fudging
    breaks monotonicity, so the evasion is imperfect.

## Walkthrough

Public reference: Rossow et al., "Detecting Hardware-Assisted Virtualization"
(DIMVA 2016). Conceptual measurement:

1. **Pick a trapping instruction.** `CPUID` forces a VM-exit and is usable from
   ring-3, making it the standard probe.
2. **Time it many times** with the cycle counter:
   ```c
   uint64_t t0 = __rdtsc();
   __cpuid(regs, 0);             /* forces a VM-exit under a hypervisor */
   uint64_t dt = __rdtsc() - t0;
   ```
   Take the minimum/median over many iterations to suppress noise.
3. **Threshold.** Native `CPUID` clusters at low cycles; virtualized clusters
   hundreds–thousands of cycles higher. A measured median above the threshold flags a
   hypervisor.
4. **Robustness.** Compare against an independent timer (HPET/PM-timer) so TSC
   offsetting cannot silently normalize the result; vary the probe (other intercepted
   ops) to resist a "trap next RDTSC" defense.

Expected observable: a bimodal latency distribution — bare metal vs virtualized — for
the same instruction on the same silicon.

!!! warning
    Used both by malware/anti-cheat to evade sandboxes and by defenders to detect a
    stealth hypervisor; documented for the technique.

## Detection

- From the VMM side: a guest tightly looping `RDTSC; CPUID; RDTSC` is the signature of
  a timing probe and can be observed via the `CPUID` exit rate.

## Mitigation

- Stealth VMMs reduce intercepts and apply TSC offsetting / "trap next RDTSC" to
  normalize the visible cost (see
  [TSC offset / TSC scaling emulation](tsc-offset-tsc-scaling-emulation.md) and
  [stealth VT-x anti-detection](stealth-vt-x-hypervisor-anti-detection.md)) — but
  cross-timer checks limit this.
- Defenders wanting to *detect* a malicious hypervisor should prefer cross-referenced
  independent clocks over a single TSC-based threshold.

## References

- C. Rossow et al., "Detecting Hardware-Assisted Virtualization" (DIMVA 2016): https://www.christian-rossow.de/publications/detectvt-dimva2016.pdf
