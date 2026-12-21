# Spectre-PHT cross-address-space out-of-place

> Mistrain a victim's conditional branch from a *separate attacker process* using a **congruent** branch — a different virtual address that aliases the victim branch in the Pattern History Table index — to steer it into a transient bounds-check bypass.

## Mechanism

!!! note
    Spectre-PHT (Spectre v1) exploits the **Pattern History Table (PHT)**, the
    directional predictor that guesses whether a conditional branch is *taken*.
    Canella et al. classify every history-based Spectre attack along two
    independent axes (Figure 3 of the paper):

    - **Where** the poisoning branch runs — in the **same address space**
      (the victim process itself) or in a **cross-address-space**
      attacker-controlled process.
    - **Which** branch does the poisoning — the vulnerable branch itself
      (**in-place**), or a branch at a **congruent virtual address**
      (**out-of-place**).

    "Cross-address-space out-of-place" is the corner that combines both: the
    attacker runs a **shadow branch in a different process**, located at a
    *congruent* virtual address rather than the victim's exact branch address.
    The invariant that makes this work: branch-prediction buffers are indexed
    by only **a subset of the branch's virtual address**, so two branches whose
    low-order address bits collide map to the **same PHT entry**. The attacker
    repeatedly executes its congruent branch in a chosen direction, biasing the
    shared 2-bit saturating counter; when the victim later reaches its own
    branch for the first time, the predictor recommends the attacker-chosen
    direction, opening a transient window that reads out-of-bounds and leaks
    via a cache covert channel.

## Walkthrough

The attacker never needs the victim's exact branch address — only a branch
that is *congruent* (shares the index bits the PHT hashes).

1. **Find a congruent address.** In the attacker process, place a conditional
   branch whose virtual address aliases the victim branch in the PHT index.
   Because only part of the address is used, many addresses are congruent.

2. **Poison the shared counter.** Execute the congruent branch many times in a
   fixed direction so the 2-bit counter saturates toward "taken":

```c
// Attacker process: congruent shadow branch, run in a tight loop.
// Its address is chosen so the PHT index collides with the victim branch.
for (int i = 0; i < N_TRAIN; i++) {
    if (always_true)            // bias the shared PHT counter "taken"
        asm volatile("nop");
}
// then yield / let the scheduler hand the core to the victim
```

3. **Victim mispredicts.** The victim process runs its bounds check
   `if (x < array_len)`. The poisoned counter makes the CPU speculate
   *in-bounds* even when `x` is out of range, transiently reading
   `array[x]` and a secret-dependent second array.

4. **Recover the secret** with Flush+Reload over the second array (see
   [flush-reload](flush-reload.md)).

??? example "Expected behavior"
    ```
    Root cause:    Pattern History Table (PHT) directional predictor
    Poison from:   a different process  (cross-address-space)
    Poison with:   a congruent branch    (out-of-place)
    Why congruent: PHT is indexed by a SUBSET of the branch virtual address,
                   so aliasing addresses share one counter
    Effect:        victim bounds check mispredicted "in-bounds"
    Leak channel:  cache (Flush+Reload / Prime+Probe)
    ```

!!! warning
    Out-of-place mistraining is what makes process-isolation alone insufficient:
    the attacker need not control or even know the victim's branch address. It
    also weakens defenses that try to match a specific "bad" branch, because the
    actual mispredicting branch lives in a different process at a different
    address.

## Detection

PHT collisions are not directly observable. Anomalous branch-misprediction
rates or unusually structured Flush+Reload activity on a sibling/neighbouring
context can hint at training loops, but detection is low-fidelity; defenses are
preventive.

## Mitigation

Spectre-PHT cannot be eradicated without serializing speculation at the
vulnerable branch. Standard approaches: data-dependent **index masking**
(clamp the index so an out-of-bounds value cannot address secrets), an
`lfence`/serializing barrier between the bounds check and the dependent load,
and compiler hardening (e.g. speculative load hardening). Disabling SMT and
flushing predictor state on context switch reduce cross-address-space training,
and [kpti](../mitigation/kpti.md) limits what kernel addresses a userspace
attacker can target.

## References

- [A Systematic Evaluation of Transient Execution Attacks and Defenses (Canella et al., USENIX Security 2019)](https://arxiv.org/pdf/1811.05441)
