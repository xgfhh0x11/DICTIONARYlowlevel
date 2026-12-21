# Speculative Dereferencing / Reviving Foreshadow

> The "prefetch" address-translation oracle was misdiagnosed: kernel/hypervisor Spectre-BTB gadgets **speculatively dereference attacker-controlled registers**, pulling user-inaccessible data into the cache — which revives Foreshadow on non-L1 data even with recommended mitigations.

## Mechanism

!!! note
    A line of microarchitectural attacks (since 2016) attributed an
    address-translation oracle and KASLR breaks to the `prefetch` *instruction*
    fetching kernel addresses. Schwarzl et al. show the root cause is different
    and more general: inside the **kernel and hypervisor** there exist
    **Spectre-BTB gadgets** that, on a mispredicted indirect branch, transiently
    execute a load through a **register whose value the user controls**. The CPU
    *speculatively dereferences* that register — performing a memory access to an
    attacker-chosen (possibly user-inaccessible) address — and the resulting
    cache state survives the rollback. The invariant broken is the same as
    [spectre-btb](spectre-btb.md): a privileged context transiently acts on
    attacker-supplied data. The consequence specific to this work: because the
    speculative load can touch arbitrary physical/kernel addresses and pull them
    toward the cache hierarchy, it supplies the data-bringing step that
    [foreshadow-l1-terminal-fault](foreshadow-l1-terminal-fault.md) needs —
    enabling **Foreshadow on data not already in L1** even when the recommended
    L1TF mitigations are enabled, because the dereference itself refills the line.

## Walkthrough

High-level reproduction follows the paper's reinterpretation, not the prefetch
narrative.

1. **Place a value in a register, then trap into the kernel/hypervisor.** A
   syscall or hypercall leaves an attacker-chosen value in a register the gadget
   will later use as a pointer.

2. **Trigger the speculative dereference.** A mispredicted indirect branch (a
   Spectre-BTB gadget in privileged code) transiently loads from `[reg]`:

??? example "Conceptual fragment"
    ```text
    user:    set register r = candidate_address ; enter kernel (syscall)
    kernel:  <Spectre-BTB gadget> -> transiently executes:  load [r]
             ; speculative access to candidate_address touches the cache
    user:    Flush+Reload over the candidate -> "hit" reveals it was dereferenced
    ```

3. **Build an address-translation oracle.** Cache "hit" vs "miss" reveals
   whether `candidate_address` is mapped / valid — leaking virtual-to-physical
   mappings and breaking KASLR-class randomization, and directly leaking
   register values.

4. **Chain into Foreshadow.** Use the dereference to bring a target line into the
   cache/L1, then apply the L1TF read to recover its contents.

!!! warning
    The headline defensive lesson: a defense that targets the *prefetch
    instruction* (the original misattribution) does nothing here. The real fix
    must address **Spectre-BTB in privileged code** and the speculative use of
    user-controlled registers.

## Detection

No architectural artifact. The covert channel is cache timing
([flush-reload](flush-reload.md)); EDR/host logs show nothing. Perf-counter
monitoring of indirect-branch mispredictions in kernel context on a watched core
is only a weak heuristic. Treat as preventive.

## Mitigation

- **Spectre-BTB defenses in privileged code**: retpoline
  ([retpoline](../mitigation/retpoline.md)) and/or eIBRS
  ([indirect-branch-restricted-speculation](../mitigation/indirect-branch-restricted-speculation.md)),
  with [indirect-branch-prediction-barrier](../mitigation/indirect-branch-prediction-barrier.md)
  at boundaries, to stop the mispredicted gadget from running.
- **Sanitize / mask user-controlled registers** before privileged indirect
  branches so a transient dereference cannot reach attacker-chosen addresses.
- **L1TF / Foreshadow mitigations** ([l1d-cache-flush](../mitigation/l1d-cache-flush.md),
  PTE inversion) remain necessary but, per the paper, are *insufficient alone*
  against the non-L1 variant; combine with the BTB defenses above.
- **KPTI** ([kpti](../mitigation/kpti.md)) reduces some user-visible kernel
  mappings but does not by itself stop the speculative dereference.

## References

- [Speculative Dereferencing of Registers: Reviving Foreshadow (Schwarzl et al., FC 2021)](https://arxiv.org/pdf/2008.02307)
- [Speculative Dereferencing of Registers: Reviving Foreshadow (CISPA publication record)](https://publications.cispa.saarland/3358/)
