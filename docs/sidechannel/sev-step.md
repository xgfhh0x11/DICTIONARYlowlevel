# SEV-Step (single-stepping framework for AMD SEV)

> A reusable framework that lets a malicious hypervisor single-step AMD SEV/SEV-SNP confidential VMs one instruction at a time, exposing page-fault tracking and cache-attack primitives — the SEV analogue of SGX-Step.

## Mechanism

AMD SEV (Secure Encrypted Virtualization) and SEV-SNP encrypt and integrity-protect guest memory so that an untrusted hypervisor cannot read VM data. But the hypervisor still controls the platform's privileged scheduling resources: the local APIC timer and the nested/second-level page tables (NPT) plus the Reverse Map Table (RMP).

!!! note
    The boundary that is weakened: SEV protects the *confidentiality and integrity of memory contents*, but **not the timing and fault behaviour of guest execution**. Because the malicious hypervisor still owns the APIC timer and NPT/RMP mappings, it can interrupt the encrypted guest after **exactly one instruction** and observe which guest pages fault. Single-stepping turns coarse, noisy microarchitectural side channels into high-resolution, per-instruction measurements — dramatically amplifying any residual leakage (instruction timing, operand-dependent cache footprints) that the encryption does not hide.

The technique mirrors **SGX-Step** (see `sgx-step-single-stepping.md`): arm the APIC timer to fire just after the guest resumes so the VM advances a single instruction before the next VM-exit, then repeat. SEV-Step combines this with NPT page-fault tracking (revoking page permissions to force exits on access) and eviction-set-based cache attacks, packaged as a single reusable research tool.

## Walkthrough

High-level, per the public SEV-Step paper (Wilke et al., TCHES 2024; arXiv:2307.14757):

1. **Calibrate the APIC timer.** From the hypervisor, choose a timer value so that, after VM entry, the guest executes one instruction before the timer interrupt forces a VM-exit.
2. **Detect single-step success.** Distinguish "advanced exactly one instruction" from zero-steps or multi-steps using a signal such as whether the instruction-page was retired/accessed — the framework reports step success so the attacker stays aligned.
3. **Track pages.** Manipulate NPT/RMP entries to remove access permissions on chosen guest pages, so each access to a tracked page produces a nested page fault the hypervisor observes (a controlled-channel signal at instruction resolution).
4. **Layer a microarchitectural channel.** Between steps, build eviction sets and run cache attacks (e.g., Prime+Probe) to read operand-dependent access patterns; the paper demonstrates Nemesis-style instruction/operand inference and extraction of a LUKS2 volume key.
5. **Reconstruct the secret** from the per-instruction fault and timing trace.

??? example "Single-step loop (conceptual)"
    ```text
    loop:
      arm_apic_timer(single_step_value)   # fire ~1 instruction after entry
      VMRUN guest                         # guest advances one instruction
      on VM-exit:
        record faulting guest page (NPT/RMP signal)
        sample cache state / instruction timing
      goto loop
    ```

## Detection

- This is a *hypervisor-side* attack against a guest, so an in-guest defender cannot directly see it. Anomaly signals that may be visible to the guest or to attestation logic:
  - **Pathologically high VM-exit / interrupt rates** relative to instructions retired (near one exit per instruction) indicate single-stepping.
  - **Massive nested-page-fault volume** on guest pages, or repeated permission flips on the same pages, suggests controlled-channel page tracking.
- On platforms exposing it, SEV-SNP **interrupt/NMI counters or the proposed single-step detection** (e.g., performance-counter-based step detection) can flag the timing pattern.

## Mitigation

- **AMD SEV-SNP single-step protection / secure TSC and interrupt restrictions** in newer firmware/CPUs aim to deny or detect APIC-timer single-stepping; keep platform firmware current.
- **Constant-time / data-oblivious code** inside the guest removes the operand- and branch-dependent footprints that single-stepping amplifies.
- Defenses that detect or randomize per-instruction faults (analogous to SGX controlled-channel mitigations) reduce the page-tracking signal.
- Treat the hypervisor as in-scope of the threat model only where the platform provides hardware single-step mitigations; otherwise SEV alone does not stop this.

## References

- [SEV-Step: A Single-Stepping Framework for AMD-SEV (arXiv:2307.14757)](https://arxiv.org/abs/2307.14757)
- [SEV-Step (IACR TCHES 2024)](https://tches.iacr.org/index.php/TCHES/article/view/11250)
- [sev-step project repository](https://github.com/sev-step/sev-step)
