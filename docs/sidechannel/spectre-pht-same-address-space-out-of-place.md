# Spectre-PHT same-address-space out-of-place

> Same-process Spectre-PHT mistraining that biases the victim conditional *without ever executing it*: the attacker runs a different "congruent" branch whose virtual address aliases the victim branch in the PHT index.

## Mechanism

!!! note
    The **Pattern History Table (PHT)** is indexed by a *subset* of the branch
    instruction's virtual-address bits combined with global branch history — not
    the full address. Two distinct branches whose addresses agree on those
    index bits are **congruent**: they map to the **same PHT entry** and share
    one saturating counter. In the Canella et al. taxonomy this is
    **Spectre-PHT, same-address-space, out-of-place (PHT-OP)**. The attacker
    builds a *shadow branch* at a virtual address congruent to the victim
    branch, then trains *that* branch toward "taken / in-bounds". Because both
    branches alias the same counter, the victim inherits the prediction.
    The key difference from the in-place (Spectre v1) variant: in-place trains
    the **exact victim branch** at the same address; out-of-place trains a
    **different congruent branch** that collides in the PHT index — useful when
    the attacker cannot drive the victim branch directly with chosen inputs but
    can run code at a chosen virtual address in the same process (e.g. a JIT,
    plugin, or sandboxed module sharing the address space).

## Walkthrough

The attacker controls a shadow branch and knows (or brute-forces) the PHT index
bits, so the shadow aliases the victim branch.

1. **Locate a congruent address.** Determine the index bits the PHT uses; place
   a shadow conditional branch at a virtual address whose index bits match the
   victim branch. Multiple instructions map to one PHT entry, so the shadow need
   not share the victim's full address — only its index bits.

```c
// Shadow (attacker) branch, placed at an address congruent to the victim
// branch in the PHT index. Trained to "taken" without touching the victim.
void shadow_train(void) {
    for (int i = 0; i < 1000; i++)
        if (1)                 // always-taken: biases the shared PHT counter
            asm volatile("nop");
}
```

2. **Train out-of-place.** Run `shadow_train()` repeatedly. Each iteration
   pushes the *shared* PHT counter toward "taken", even though the victim branch
   never executes.

3. **Hand off to the victim.** Invoke the victim path once. Its conditional
   reuses the shadow-biased counter, mispredicts "in-bounds", and speculatively
   executes the guarded body past the bounds check.

4. **Recover.** Read the transient secret through a covert channel (Flush+Reload
   over a probe array), exactly as in the in-place case.

??? example "Expected behavior"
    ```
    Variant:    Spectre-PHT, same-address-space, out-of-place (PHT-OP)
    Trained:    a DIFFERENT congruent branch (shadow), not the victim branch
    Aliasing:   shadow & victim share PHT index bits -> same counter
    Trigger:    victim branch inherits the shadow's biased prediction
    Use case:   attacker can run code at a chosen VA but not drive the victim
    Channel:    Flush+Reload (cached slot == leaked secret byte)
    ```

## Detection

Indistinguishable at the architectural level from normal branching; only
microarchitectural artifacts (anomalous mispredictions on an untrained victim
branch) hint at it. Defenses are preventive.

## Mitigation

Speculation barriers / index masking on the victim gadget remain effective
regardless of *how* the PHT was poisoned. Flushing or partitioning the branch
predictor on context switch reduces residual training; for the indirect-branch
sibling see [../mitigation/retpoline.md](../mitigation/retpoline.md) and
[../mitigation/indirect-branch-prediction-barrier.md](../mitigation/indirect-branch-prediction-barrier.md).

## References

- [Canella et al., "A Systematic Evaluation of Transient Execution Attacks and Defenses" (USENIX Security 2019)](https://arxiv.org/abs/1811.05441)
- [Kocher et al., "Spectre Attacks: Exploiting Speculative Execution" (IEEE S&P 2019)](https://spectreattack.com/spectre.pdf)
