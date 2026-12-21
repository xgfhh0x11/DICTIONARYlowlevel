# Indirect Branch Predictor Mistraining

> Poison the CPU's indirect-branch predictor (BTB/global history) so a victim's `jmp/call [reg]` speculatively jumps to an attacker-chosen gadget — the core of Spectre v2 (Branch Target Injection).

## Mechanism

!!! note "Indirect branches are predicted, and prediction is shared"
    An indirect branch (`jmp *%rax`, virtual call, etc.) has a target the CPU does
    not know until the operand is resolved. To avoid stalling, the front end
    **predicts** the target from history stored in the Branch Target Buffer (BTB),
    often indexed using a subset of the branch's virtual address bits together
    with the accumulated **global branch history** (BHB). Critically, this
    predictor state is frequently **shared** across privilege levels, SMT
    siblings, and address spaces, and aliases on partial address bits.

    An attacker who executes their own branches so that they land in the *same*
    predictor entries the victim will use can install a malicious target. When the
    victim later executes its indirect branch, the CPU **speculatively** jumps to
    the attacker's chosen address (a "disclosure gadget") before resolving the
    real target. The transient execution then leaks data through a cache side
    channel; the architectural state is rolled back, but the microarchitectural
    trace remains.

This is the predictor-poisoning mechanism behind
[Branch Target Buffer Poisoning](branch-target-buffer-poisoning.md) (Spectre v2);
related collisions are covered in [BTB Collision](btb-collision.md) and history
effects in [Branch History Buffer fingerprinting](branch-history-buffer-fingerprinting.md).

## Walkthrough

**1. Choose mistraining mode.**

```text
out-of-place, cross-address-space : train aliasing branches in attacker
                                    process to steer victim's branch
in-place,  same-address-space     : repeatedly run the victim's own branch
                                    with valid inputs to bias its BTB entry
```

In-place training can survive defenses that flush/partition the BTB on domain
entry, because the poisoning happens inside the victim domain.

**2. Align history and address.** Execute a sequence so the BHB and the indexing
address bits match the victim branch's, mapping your malicious target into the
entry the victim will consult.

```text
replay a branch trail to set BHB == victim's history at the indirect branch
ensure source address aliases the victim branch in the BTB index
```

**3. Trigger and exfiltrate.** Cause the victim to execute the poisoned indirect
branch; it speculatively runs the gadget, which loads secret-dependent data into
the cache. Recover via Flush+Reload / Prime+Probe.

??? example "Speculative redirect (conceptual)"
    ```text
    victim:  call  *handler          ; predicted target = attacker gadget
    gadget:  mov   al, [secret]       ; transient
             mov   rbx, [array+al*4096] ; leaks 'al' into cache set
    attacker: time array accesses -> recover secret byte
    ```

!!! warning "Aliasing, not exact addresses, is enough"
    Because the BTB indexes on a *subset* of address bits plus history, the
    attacker rarely needs identical virtual addresses — partial aliasing into the
    same entry suffices, which is what makes cross-address-space mistraining
    practical.

## Detection

- `perf` mispredict/`br_misp_retired` spikes during attack loops.
- Repeated, history-shaping branch trails before sensitive transitions.

## Mitigation

- **IBRS / eIBRS, STIBP, IBPB** restrict or barrier predictor sharing across
  privilege and SMT; **retpoline** replaces indirect branches with a
  return-based construct that is not predicted from the BTB.
- **BHB clearing / BHI controls** for global-history-based variants.

## References

- Kocher et al. *Spectre Attacks: Exploiting Speculative Execution.* IEEE S&P 2019 — <https://spectreattack.com/spectre.pdf>
- Canella et al. *A Systematic Evaluation of Transient Execution Attacks and Defenses.* USENIX Security 2019 — <https://arxiv.org/pdf/1811.05441>
- Li et al. *Indirector: High-Precision Branch Target Injection Attacks.* USENIX Security 2024 — <https://www.usenix.org/system/files/usenixsecurity24-li-luyi.pdf>
