# Spectre Variant 2 (Branch Target Injection) on Arm

> Branch-predictor poisoning of indirect-branch (and return) targets on Arm cores, steering victim speculation into an attacker-chosen gadget that leaks via a cache channel (CVE-2017-5715).

## Mechanism

!!! note "Bug class / invariant crossed"
    Arm cores predict the *target* of indirect branches and returns from
    microarchitectural history structures (a branch-target / branch-history
    buffer and a return stack) that are **shared, address-indexed, and not
    privilege-tagged** across execution levels and, on SMT cores, across
    hardware threads. The architecture deliberately leaves the form of these
    predictors unspecified, so nothing prevents an attacker from training them.
    By executing branches at congruent virtual addresses, an attacker primes a
    target prediction so that, when the victim later executes an indirect
    branch or return, the core speculatively fetches and executes a
    **disclosure gadget** of the attacker's choosing. The transiently executed
    gadget reads secret state and encodes it into a persistent
    microarchitectural footprint (typically a cache line), which survives the
    squash even though architectural state is rolled back. The boundary
    crossed is *control-flow integrity of speculation*: privileged code runs an
    instruction stream the attacker chose, not the one its program dictates.

## Walkthrough

High-level, from the Arm *Cache Speculation Side-channels* whitepaper and the
Trusted Firmware-A TFV-6 advisory.

??? example "Conceptual reproduction"
    1. **Locate a gadget.** Find code reachable after a victim indirect branch
       or return that loads a secret and uses it to index a probe array
       (a Spectre-style "leak" gadget).
    2. **Train the predictor.** From attacker context, repeatedly execute a
       branch whose source address is congruent (in the bits the predictor
       indexes) with the victim's indirect branch, biasing the stored target
       toward the gadget.
    3. **Invoke the victim.** Transition into the victim (syscall, hypercall,
       or cross-thread on SMT). Its indirect branch mispredicts to the gadget
       and speculatively executes it before the real target resolves.
    4. **Recover.** Use a cache-timing channel
       (see [Flush+Reload](flush-reload.md) / [Prime+Probe](prime-probe.md))
       to read which probe line the gadget touched, decoding the secret byte.

## Detection

!!! warning "Signals are indirect"
    - **Exposure inventory:** on Linux, read
      `/sys/devices/system/cpu/vulnerabilities/spectre_v2` to confirm whether
      a core is reported vulnerable and which mitigation is active.
    - **Firmware/SMCCC probing:** monitor for unexpected
      `SMCCC_ARCH_WORKAROUND_1` discovery calls or firmware that reports the
      workaround absent.
    - **Microarchitectural anomalies:** high rates of branch mispredictions,
      flushes, and cache-miss bursts (PMU counters) co-located with
      cross-privilege transitions or busy sibling SMT threads can indicate
      mistraining attempts, though they are not specific.
    - There is **no reliable architectural log** of a single transient leak;
      detection is statistical and best paired with EDR that flags abnormal
      tight syscall/hypercall loops.

## Mitigation

- **Branch-predictor invalidation on entry.** Affected Cortex-A cores
  (e.g. A15, A57, A72, A73, A75 and several AArch32 cores) invalidate the
  branch predictor on secure-world / privilege entry — via `BPIALL`,
  `ICIALLU`, or an MMU disable/enable sequence depending on the core. Firmware
  exposes this efficiently through the `SMCCC_ARCH_WORKAROUND_1` SMC call.
- **Software predictor hardening.** Compiler/OS use of trampoline-style
  indirect-branch restriction (analogous to [retpoline](../mitigation/retpoline.md)) and
  speculation barriers (`CSDB`, `DSB`+`ISB`) at trust boundaries.
- **SMT and context hygiene.** Flush/partition predictor state on context
  switch and VM exit; consider disabling SMT for high-assurance workloads.
- Keep CPU firmware, microcode-equivalent updates, hypervisor, and kernel
  current; verify the active mitigation through the sysfs file above.

## References

- [Arm — Cache Speculation Side-channels whitepaper (v2.5, June 2020)](https://documentation-service.arm.com/static/61f904cafa8173727a1b7286?token=)
- [Trusted Firmware-A — Advisory TFV-6 (CVE-2017-5753 / CVE-2017-5715 / CVE-2017-5754)](https://trustedfirmware-a.readthedocs.io/en/latest/security_advisories/security-advisory-tfv-6.html)
- [Linux kernel — Spectre Side Channels documentation](https://docs.kernel.org/admin-guide/hw-vuln/spectre.html)
