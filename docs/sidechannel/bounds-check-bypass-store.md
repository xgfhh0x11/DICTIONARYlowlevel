# Bounds Check Bypass Store

> Spectre v1.1: speculatively bypass a bounds check on a *store* so an out-of-bounds write executes transiently, overwriting return addresses or pointers to hijack speculative (and chained) control flow.

## Mechanism

!!! note
    Classic Spectre v1 (Bounds Check Bypass) leaks data via a transient
    out-of-bounds *load*. BCBS (Spectre v1.1 / CVE-2018-3693) extends the idea
    to **stores**. The invariant: when a conditional bounds check guarding a
    store is mispredicted as in-bounds, the CPU **speculatively performs the
    write** to an out-of-bounds address before the branch resolves. Although
    the store is squashed architecturally, its effects survive long enough to
    matter: a transient store can **overwrite a return address, a function
    pointer, or another value already buffered in the store queue**, and a
    *subsequent* transient load/branch can consume the poisoned value. This
    creates "speculative buffer overflows" — the speculative analogue of a
    classic stack/heap overflow — letting an attacker steer transient execution
    to an arbitrary disclosure gadget and widen the leak far beyond a single
    array read.

## Walkthrough

A vulnerable pattern is a bounds-checked store into a buffer where the index is
attacker-controlled:

```c
// 'idx' is attacker-controlled; the branch is trained to predict in-bounds.
if (idx < array_len) {            // mispredicted as taken
    array[idx] = value;           // speculative OOB store (BCBS)
}
```

1. **Train the predictor.** Call repeatedly with in-bounds `idx` so the branch
   predictor learns "taken".

2. **Mistrain + supply OOB index.** Provide `idx` that points at, e.g., a saved
   return address or a code pointer. During the misprediction window the CPU
   *speculatively writes* `value` there.

3. **Chain it.** Combine with a speculative load of that overwritten pointer to
   redirect transient control flow to a disclosure gadget — speculative ROP /
   "return-oriented" transient execution.

```c
// Conceptual chained gadget: a speculative store overwrites a pointer that a
// later speculative load dereferences and uses to index a probe array.
if (i < n) ptrs[i] = attacker_ptr;     // BCBS speculative store
... // later, transiently:
char x = *ptrs[j];                     // speculative load of poisoned pointer
probe[x * 4096];                       // FLUSH+RELOAD leakage signal
```

??? example "Expected behavior"
    ```
    Variant:   Spectre v1.1 (BCBS), CVE-2018-3693
    Primitive: transient out-of-bounds STORE -> speculative buffer overflow
    Effect:    overwrite return addr / pointers -> steer transient control flow
    Decode:    FLUSH+RELOAD (or any cache covert channel) recovers leaked bytes
    ```

## Detection

Hard at runtime. Static analysis / compiler tooling can flag bounds-checked
stores followed by indirect use; performance-counter anomalies on heavy
misprediction are weak signals.

## Mitigation

Insert speculation barriers (`lfence`) after bounds checks on sensitive stores;
**Speculative Store Bypass** / store-hardening mitigations; index masking
(clamp `idx` to a power-of-two mask); avoid speculative writes to security-
critical locations (return addresses, vtables). Compilers add barriers on
flagged patterns.

## References

- [Speculative Buffer Overflows: Attacks and Defenses (Kiriansky & Waldspurger, arXiv:1807.03757)](https://arxiv.org/abs/1807.03757)
