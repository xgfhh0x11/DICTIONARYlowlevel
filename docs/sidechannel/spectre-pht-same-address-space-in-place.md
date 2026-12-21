# Spectre-PHT same-address-space in-place

> The classic Spectre v1 bounds-check bypass: attacker and victim are the same process, the attacker trains the *exact* victim branch with in-bounds inputs, then supplies one out-of-bounds input so the conditional speculates past its own bounds check.

## Mechanism

!!! note
    Conditional branches are predicted by the **directional predictor**, a
    **Pattern History Table (PHT)** of saturating counters indexed by branch
    address and global branch history. In the Canella et al. transient-execution
    taxonomy this variant is **Spectre-PHT, same-address-space, in-place
    (PHT-IP)**: the mistraining branch and the victim branch are *one and the
    same instruction at the same virtual address*. Repeatedly executing that
    branch with valid (in-bounds) inputs drives its PHT counter toward
    "taken / pass the check". When the attacker finally supplies an
    out-of-bounds index, the CPU **predicts the bounds check still passes** and
    speculatively executes the guarded body before the comparison retires. The
    transient load touches secret-dependent memory, leaving a
    microarchitectural footprint (a cached line) that survives the squash and is
    recovered through a covert channel such as Flush+Reload.

## Walkthrough

The canonical gadget from Kocher et al. — the attacker fully controls `x`:

```c
// Victim gadget. array1_size, array1, array2 are shared with the attacker.
uint8_t array1[16];                 // array1_size == 16
uint8_t array2[256 * 512];          // Flush+Reload probe array

void victim(size_t x) {
    if (x < array1_size)            // bounds check -- trained to "pass"
        temp &= array2[array1[x] * 512];   // transient OOB read + encode
}
```

1. **Flush** the 256 cache-line-spaced slots of `array2` and `array1_size`.

2. **Train in-place**: call `victim()` many times with valid `x`
   (`0..array1_size-1`). Each call exercises the *same* branch instruction,
   biasing its PHT counter toward "taken / in-bounds".

3. **Trigger**: call `victim()` with a malicious `x` that points well outside
   `array1` (e.g. into a secret). With `array1_size` evicted from cache, the
   comparison is slow to resolve; the PHT predicts in-bounds and the CPU
   speculatively computes `array2[secret * 512]`.

4. **Reload**: time each `array2` slot. The fast (cached) slot index `i` reveals
   `secret = i`. Repeat across offsets to dump arbitrary memory.

??? example "Expected behavior"
    ```
    Variant:    Spectre-PHT, same-address-space, in-place (Spectre v1)
    Trained:    the exact victim branch, same virtual address
    Mistrain:   in-bounds inputs bias the branch's own PHT counter
    Trigger:    one out-of-bounds index -> speculative bounds-check bypass
    Channel:    Flush+Reload over array2 (cached slot == secret byte)
    Result:     read of memory the bounds check should have blocked
    ```

## Detection

Hard to observe directly; high branch-misprediction or Flush+Reload cache-miss
rates on a victim gadget can be a weak signal. Defenses are preventive, not
detective.

## Mitigation

Insert a speculation barrier (`lfence`) or an index mask between the bounds
check and the dependent load so the load cannot proceed on the predicted path;
data-dependent array masking; pointer/index sanitization in JITs. See
[../mitigation/retpoline.md](../mitigation/retpoline.md) (for the indirect-branch
sibling) and the general [Spectre](spectre.md) overview.

## References

- [Kocher et al., "Spectre Attacks: Exploiting Speculative Execution" (IEEE S&P 2019)](https://spectreattack.com/spectre.pdf)
- [Canella et al., "A Systematic Evaluation of Transient Execution Attacks and Defenses" (USENIX Security 2019)](https://arxiv.org/abs/1811.05441)
