# μRL / microRL discovered transient gadgets

> A reinforcement-learning fuzzer (μRL) that automatically discovers new transient-execution leak sequences on modern Intel cores, finding instruction combinations (e.g. SERIALIZE, VERR/VERW, CLMUL, MMX↔x87) that leak bytes without faults, assists, or interrupts.

## Mechanism

!!! note "Bug class / invariant"
    Transient-execution leaks arise when speculatively/transiently executed
    instructions access secret data and leave a microarchitectural footprint
    before being squashed. Finding such gadgets is hard: the instruction-sequence
    space is enormous and many leaks only manifest under narrow conditions, so
    random fuzzing misses them. μRL treats discovery as a reinforcement-learning
    problem — an agent issues candidate instruction sequences, observes real-time
    feedback (byte-leakage signal, microarchitectural counters), and learns to
    *prioritize* sequences more likely to leak. The notable result is that it
    surfaced leaky sequences that produce observable byte leakage **without**
    triggering microcode assists, faults, or interrupts — i.e. they evade the
    usual assumptions that transient leaks require an exception/assist, widening
    the class of exploitable gadgets defenders must consider.

## Walkthrough

High-level, from the μRL paper (arXiv 2502.14307; academic):

1. Define an RL environment where actions are instruction-sequence mutations and
   the reward reflects observed transient byte leakage.
2. Run the agent against target microarchitectures (the paper used Intel
   Skylake-X and Raptor Lake), letting it learn productive sequences.
3. The agent converges on leaky sequences drawn from instructions such as
   `SERIALIZE`, `VERR`/`VERW`, `CLMUL`, MMX↔x87 transitions, and `LSL`+`RDTSCP`,
   `LAR` — without generating assists/faults/interrupts.
4. Discovered gadgets are then analyzed/validated as transient leakage primitives.

??? example "Why this matters defensively"
    It is an automated *discovery* technique, not a single CVE — it expands the
    catalogue of transient gadgets and shows ML can outpace manual auditing.

## Detection

- The output is gadget *classes*; detection focuses on the resulting transient
  leaks, which (as with all transient channels) leave no architectural trace.
- Monitor for harnesses that pair unusual instruction mixes (e.g. heavy
  `SERIALIZE`/`VERW`/MMX-x87 transitions) with cache-timing probe loops.
- Track vendor advisories prompted by such research; absence of associated
  microcode/OS mitigations is the actionable condition.

## Mitigation

- Apply CPU microcode and OS mitigations issued in response to specific gadgets
  the technique surfaces (e.g. existing MDS/`VERW`-flush style buffer-clearing
  where relevant).
- Keep generic transient-execution hardening enabled (speculation barriers,
  index masking, buffer-clearing on domain transitions).
- For high-assurance code, prefer data-oblivious implementations so any
  discovered gadget yields no secret-dependent footprint.

## References

- [μRL: Discovering Transient Execution Vulnerabilities Using Reinforcement Learning (arXiv 2502.14307)](https://arxiv.org/abs/2502.14307)
- [μRL paper PDF](https://arxiv.org/pdf/2502.14307)
