# Training Solo (CVE-2024-28956, CVE-2025-24495)

> Self-training Spectre-v2: a victim domain trains its own indirect-branch predictor, re-enabling cross-privilege branch-target injection even with hardware domain isolation; exposed by Indirect Target Selection (ITS) and a Lion Cove predictor flaw.

## Mechanism

!!! note "Bug class / invariant"
    Post-Spectre-v2 defenses (eIBRS, IBPB, retpoline, mode-based isolation) rest
    on a *domain isolation* invariant: branch predictions trained in a less
    privileged domain must not steer indirect branches in a more privileged
    domain. Training Solo shows that isolation can be bypassed *without* a
    cross-domain attacker, because the **victim trains itself**: training and the
    mispredicted speculative execution both happen inside the same privileged
    domain (kernel/hypervisor). Two hardware issues enable this. Indirect Target
    Selection (ITS, CVE-2024-28956) lets a *direct* branch influence the
    prediction of an indirect branch, so attacker-influenced indirect targets can
    be primed within-domain. A Lion Cove predictor bug (CVE-2025-24495) similarly
    lets predictor state cross what should be an isolation boundary. The result
    re-enables classic user→user, guest→guest, and even guest→host Spectre-v2.

## Walkthrough

High-level, from VUSec's Training Solo (disclosed, mitigated):

1. Identify a "self-training" gadget where a privileged domain's own branches
   can be coerced (via ITS direct→indirect influence) to mistrain an indirect
   branch within the same domain.
2. Drive the privileged code so its indirect branch speculatively jumps to an
   attacker-chosen in-domain gadget.
3. The transient gadget reads privileged memory and encodes a secret into a
   microarchitectural channel (e.g. cache).
4. Recover the secret with cache timing. VUSec reported end-to-end kernel-memory
   leakage on recent Intel CPUs at up to ~17 KB/s.

## Detection

- Transient leaks leave no architectural trace; detection targets harnesses,
  not the channel.
- Confirm microcode and OS mitigations are present (their absence is the key
  detectable condition). Linux exposes mitigation status under
  `/sys/devices/system/cpu/vulnerabilities/` (e.g. spectre_v2 / its entries).
- Watch for processes combining unusual branch-mistraining loops with cache
  timing probes and frequent privilege transitions.

## Mitigation

- Apply Intel microcode updates for CVE-2024-28956 (ITS, 9th–11th gen Core /
  2nd–3rd gen Xeon) and CVE-2025-24495 (Lion Cove: Lunar Lake / Arrow Lake).
- Apply Linux kernel patches and, where applicable, hypervisor (KVM) updates;
  some configurations also require BHI/IBPB hardening to remain enabled.
- Keep generic Spectre-v2 mitigations (eIBRS/retpoline as advised per platform)
  enabled; verify status after updates.

## References

- [VUSec — Training Solo](https://www.vusec.net/projects/training-solo/)
- [Training Solo paper (S&P 2025)](https://download.vusec.net/papers/trainingsolo_sp25.pdf)
- [The Register — Intel Spectre defenses scared off once again](https://www.theregister.com/2025/05/13/intel_spectre_race_condition/)
