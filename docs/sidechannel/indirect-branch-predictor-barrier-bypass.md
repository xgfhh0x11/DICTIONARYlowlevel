# Indirect Branch Predictor Barrier bypass (Post-Barrier Spectre, Intel cross-process)

> Some Intel cores retain **return** predictions after an IBPB that was supposed to flush them, so an attacker can mistrain the return predictor *before* the barrier and still hijack speculative returns *after* it — breaking the process/privilege isolation IBPB is meant to enforce (CVE-2023-38575).

## Mechanism

!!! note "Why it works (the broken invariant)"
    The **Indirect Branch Prediction Barrier (IBPB)** is the architectural
    promise the kernel relies on at a security boundary: after `IBPB`, branch
    predictions trained by the previous context can no longer steer speculation
    in the new context. Mitigation code issues IBPB on context switch / VM exit /
    privilege change precisely so that pre-barrier training cannot survive into a
    victim domain.

    The "Breaking the Barrier" research (Wikner et al., ETH Zurich) shows this
    promise is **incomplete on affected Intel microarchitectures**: IBPB flushes
    indirect-branch targets but **neglects certain return predictions**, which
    persist across the barrier (Intel: "non-transparent sharing of return
    predictor targets between contexts," **CVE-2023-38575 / INTEL-SA-00706**).
    The invariant that IBPB *fully* resets prediction state is therefore false
    for returns.

    Attack consequence: an attacker mistrains the **return predictor before**
    issuing/crossing IBPB, then — after the barrier, inside the privileged or
    cross-process victim — a `ret` consults the stale, attacker-shaped
    prediction and **speculatively jumps to a disclosure gadget**. The leak path
    is the same as [RSB-poisoning](rsb-poisoning.md) /
    [Spectre-RSB](spectre-rsb.md), but the novelty is that it survives the very
    barrier defenders trust. (The paper's AMD variant, "PB-Inception," exploits
    AMD's IBPB neglecting return predictions; see the AMD
    [inception](inception.md) entry for the SRSO family.)

## Walkthrough

Conceptual reproduction from the public ETH writeup and Intel advisory;
gadget/offset specifics are omitted.

1. **Mistrain returns before the barrier.** In the attacker context, drive the
   return predictor toward an attacker-chosen target T.

```text
pre-barrier:  train return-predictor entry -> T   (attacker context)
```

2. **Cross the boundary (with IBPB).** A context switch / privilege change /
   `suid` exec issues IBPB. On affected cores the return prediction for T is
   *not* invalidated.

3. **Trigger in the victim.** The victim executes a `ret` that, on the affected
   core, mispredicts to the surviving target T and transiently runs a gadget.

```text
post-barrier (victim):  ret  --mispredict-->  T  --> probe[secret*STRIDE]
```

4. **Recover.** Read back the secret-dependent cache footprint with
   [Flush+Reload](flush-reload.md).

??? example "Reported facts (ETH 'Breaking the Barrier' / Intel SA)"
    ```text
    Intel CVE:   CVE-2023-38575 (INTEL-SA-00706)
    Effect:      return predictions survive an IBPB that should flush them
    Affected:    Intel Golden Cove / Raptor Cove cores
                 (12th-14th gen Core; 5th-6th gen Xeon)
    Demonstrated: end-to-end cross-process leak of a root password hash from a
                  SUID process on Linux
    AMD variant: "PB-Inception" (AMD IBPB neglects return predictions)
    ```

## Detection

- Detection is preventive, not detective: the attack is local code with no
  unusual syscalls; branch-misprediction counters are far too noisy to flag it
  reliably.
- Posture checks are the practical signal: verify **microcode revision** against
  the fix that makes IBPB also flush return predictions, and confirm the kernel's
  IBPB mode (`/sys/devices/system/cpu/vulnerabilities/spectre_v2`) reflects the
  intended barrier coverage at boundaries (context switch / SUID / VM exit).

## Mitigation

- **Intel microcode update** that makes IBPB invalidate return predictions
  (firmware/`intel-microcode`); Intel published the fix for CVE-2023-38575.
- **Apply Linux kernel updates** that adjust IBPB usage for the post-barrier
  case; ensure IBPB is actually issued at the relevant boundaries rather than the
  performance-minimizing "conditional" default where it would leave gaps.
- Where SUID/cross-process isolation matters, force **IBPB on transitions to
  privileged/SUID processes** (some hardened kernels enable this by default).
- AMD systems: apply kernel/microcode updates addressing the PB-Inception
  return-prediction gap.

## References

- [Breaking the Barrier (ETH Zurich COMSEC project page)](https://comsec.ethz.ch/research/microarch/breaking-the-barrier/)
- [Post-barrier Return Stack Buffer Predictions — CVE-2023-38575 / INTEL-SA-00706 (Intel)](https://www.intel.com/content/www/us/en/developer/articles/technical/software-security-guidance/advisory-guidance/post-barrier-return-stack-buffer-predictions.html)
- [CVE-2023-38575 (NVD)](https://nvd.nist.gov/vuln/detail/CVE-2023-38575)
- [Intel, AMD CPUs on Linux impacted by newly disclosed Spectre bypass (BleepingComputer)](https://www.bleepingcomputer.com/news/security/intel-amd-cpus-on-linux-impacted-by-newly-disclosed-spectre-bypass/)
