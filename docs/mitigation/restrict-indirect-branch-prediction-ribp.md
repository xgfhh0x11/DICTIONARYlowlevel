# Restrict indirect branch prediction / RIBP

> ARM's family of context-isolation controls for indirect/branch-history predictors — the AArch64 counterpart to x86 IBRS/STIBP that stops one execution context from training another's indirect-branch targets and driving a Spectre-v2 / branch-target-injection leak.

## Mechanism

!!! note
    Spectre-v2 (branch target injection)
    works because indirect-branch predictors and branch-history state are often
    **shared across contexts** — privilege levels, processes, or SMT siblings.
    An attacker trains the predictor so a *victim's* indirect branch
    speculatively jumps to an attacker-chosen target, executing a transient
    gadget that leaks secrets through a cache side channel.

    "Restrict indirect branch prediction" (RIBP) is the umbrella for ARM's
    answer: controls that **prevent prediction state created in one context from
    influencing indirect branches in a more-privileged or different context.**
    Conceptually this mirrors x86's
    [IBRS](indirect-branch-restricted-speculation.md) (restrict speculation of
    indirect branches across privilege),
    [STIBP](single-thread-indirect-branch-predictors.md) (don't let a sibling
    thread steer your predictions), and
    [IBPB](indirect-branch-prediction-barrier.md) (a barrier that discards
    earlier training). The boundary holds because the predictor is forced to
    *forget or ignore* cross-context training at trust transitions.

On ARM the realization differs by core. Some implement architectural context
controls (e.g. FEAT_CSV2 / context-number registers so predictions are tagged
by context); others require **invalidating the branch predictor on context
switch**, a **`clearbhb`**-style sequence, or a firmware call —
`SMCCC_ARCH_WORKAROUND_3` — to scrub branch-history/indirect-predictor state
before any subsequent indirect branch. Related Branch History Buffer (BHB)
attacks (Spectre-BHB) are mitigated by the same predictor-isolation philosophy.

## Walkthrough

Conceptual, drawn from ARM's Spectre-BHB whitepaper and Linux's arm64
proton-pack mitigation.

1. **Training.** Attacker code in context A repeatedly executes indirect
   branches so the shared predictor/BHB associates certain histories with
   attacker-chosen targets.

2. **Transition.** Control passes to context B (kernel entry, process switch,
   or the SMT sibling runs the victim).

3. **Mis-speculation.** Without isolation, B's indirect branch inherits A's
   training and speculatively executes an attacker-selected gadget, leaving a
   secret-dependent footprint in the cache.

4. **RIBP cuts the link.** With restricted indirect branch prediction, the
   transition either tags predictions by context, invalidates the predictor, or
   issues a barrier/firmware workaround — so B's branch can no longer be steered
   by A. Representative kernel logic at the boundary:

   ```text
   on_context_switch / kernel_entry:
       apply_indirect_branch_isolation()   # CSV2 context tag, clearbhb,
                                            # or SMCCC_ARCH_WORKAROUND_3 firmware call
   ```

!!! warning
    These controls have a **performance cost** (barriers/flushes on hot
    transitions), so vendors apply them selectively per affected core. Research
    such as Branch Privilege Injection shows hardware predictor mitigations can
    themselves harbor races — predictor isolation reduces, but does not provably
    eliminate, transient-execution leakage.

## Detection

Transient-execution attacks are by design **architecturally invisible**, so
direct host detection is weak. Defenders rely instead on **configuration
attestation**: confirm the platform reports the relevant indirect-branch /
Spectre-v2 mitigation as active (on Linux, the `vulnerabilities` sysfs entries
for spectre_v2 / BHB), confirm firmware exposes `SMCCC_ARCH_WORKAROUND_3`, and
flag hosts that report "Vulnerable" or "mitigation forced off." Microarchitectural
side-channel attempts may surface only as anomalous high-rate cache-timing /
mispredict activity, which is noisy and rarely actionable on its own.

## Mitigation

- **Deploy the stack:** apply CPU firmware/microcode and OS updates so the
  kernel selects the correct per-core mitigation (context tagging, predictor
  invalidation on switch, `clearbhb`, or the firmware workaround).
- **Pair with software discipline:** [retpoline](retpoline.md)-style call
  conversion and barrier insertion remain relevant where hardware controls are
  absent or incomplete.
- **Hardening / caveats:** do not disable the mitigation for performance unless
  the threat model permits it; isolation does not cover Spectre-v1 (bounds-check
  bypass) or data-only channels, and newly disclosed predictor races may require
  fresh firmware. Treat "mitigation present" as a *reported state to attest*, not
  a guarantee.

## References

- [Arm Whitepaper: Spectre-BHB — Speculative Target Reuse Attacks](https://developer.arm.com/Arm%20Security%20Center/Spectre-BHB)
- [Spectre Side Channels — The Linux Kernel admin guide](https://docs.kernel.org/admin-guide/hw-vuln/spectre.html)
- [Branch Privilege Injection: Compromising Spectre v2 Hardware (ETH Zurich COMSEC)](https://comsec.ethz.ch/wp-content/files/bprc_sec25.pdf)
