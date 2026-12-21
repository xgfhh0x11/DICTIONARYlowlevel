# Phantom Speculation

> Forcing the CPU to speculatively execute a branch (an indirect JMP/CALL) at a program location that contains *no branch at all*, opening an attacker-controlled transient window.

## Mechanism

!!! note
    Branch predictors on some AMD Zen cores can decide to redirect the front end
    *before* the instruction at the current address has even been decoded — the
    predictor associates a fetch address with a predicted branch target purely from
    history, independent of what bytes actually live there. Phantom speculation
    abuses this: an attacker trains the branch predictor so that a benign,
    non-branch instruction (the paper's example: a plain `XOR`, or a `RET`) is
    treated as an indirect `JMP`/`CALL` to an attacker-chosen target. The transient
    execution starts at that target even though no architectural branch exists at
    the source — a "phantom" branch.

Phantom speculation (Wikner & Razavi, "Phantom: Exploiting Decoder-detectable
Mispredictions", MICRO 2023; CVE-2022-23825) is significant because it does not
require a real branch gadget to hijack — it manufactures speculation anywhere. It
is the primitive underneath **Inception** (CVE-2023-20569), where a phantom branch
is steered so the CPU believes a `XOR` is a recursive `CALL`, overflowing the
Return Stack Buffer with an attacker-controlled return target and leaking kernel
memory (e.g. `/etc/shadow`) on all AMD Zen CPUs.

## Walkthrough

The technique (conceptual): mistrain the predictor against an aliasing source
address, then trigger speculation at a victim instruction that is not a branch.

```text
1. Pick a source virtual address S that aliases (in the BTB/predictor index)
   with a victim instruction the CPU will fetch.
2. Train: repeatedly execute a real indirect branch at S whose target is a
   chosen disclosure/recursion gadget, teaching the predictor target T.
3. Trigger: cause the victim to fetch the non-branch instruction. The predictor
   fires a "phantom" JMP/CALL to T before decode contradicts it.
4. Transient code at T runs and leaks via a cache covert channel; on Inception,
   T re-injects into the RSB to sustain unbounded speculation.
```

Inception's recursion trick, illustrated:

```text
Architecturally:  xor eax, eax     ; harmless
Phantom belief :  call <attacker T>; pushes a poisoned return onto the RSB,
                  recursively overflowing it so subsequent RETs speculate to T
Result         :  attacker-controlled transient execution -> kernel memory leak
```

## Detection

No clean architectural trace; the leak is transient. Defenders rely on knowing
microcode/firmware mitigation state and on detecting heavy cache-channel probing.

## Mitigation

- AMD microcode updates plus software (the Linux mitigations report under
  `/sys/devices/system/cpu/vulnerabilities/spec_rstack_overflow` for the
  Inception/SRSO family). On affected Zen parts an IBPB-on-context-switch /
  SRSO mitigation is applied.
- Flushing branch-predictor state across privilege boundaries reduces cross-domain
  training.

## References

- [Phantom: Exploiting Decoder-detectable Mispredictions (Wikner & Razavi, MICRO 2023)](https://comsec.ethz.ch/wp-content/files/phantom_micro23.pdf)
- [INCEPTION: Exposing New Attack Surfaces with Training in Transient Execution (USENIX 2023)](https://comsec.ethz.ch/wp-content/files/inception_sec23.pdf)
- [Inception research page (ETH Zurich COMSEC)](https://comsec.ethz.ch/research/microarch/inception/)
