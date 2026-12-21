# Meltdown-BND

> The MPX `bnd`-instruction (`bndcl`/`bndcu`) leaf of Meltdown-BR: transiently leak out-of-bounds data in the window after a hardware bounds check raises #BR but before the exception is handled — a Meltdown-type bounds-check bypass with no branch prediction involved.

## Mechanism

!!! note "Why it works"
    Intel **Memory Protection eXtensions (MPX)** provide hardware array
    bounds-checking via the `bndcl` (check lower) and `bndcu`/`bndcn` (check upper)
    instructions. When an index is out of range, these instructions
    architecturally raise a **bound-range-exceeded exception (#BR)**.

    Meltdown-BND is the MPX-specific instantiation of [Meltdown-BR](meltdown-br.md)
    in the Canella et al. taxonomy (the `bnd` leaf). Its invariant is the same as
    every Meltdown-type effect: **the #BR exception is handled lazily**. After the
    `bndcl`/`bndcu` detects the violation, the CPU still **transiently executes the
    dependent instructions** that read and encode the out-of-bounds data, before
    the fault retires and squashes them.

    Crucially this is **not** a Spectre attack. The authors note that, per
    Oleksenko et al., *"neither `bndcl` nor `bndcu` exert pressure on the branch
    predictor, indicating that there is no prediction happening."* There is no
    mistrained predictor — the leak comes purely from delayed exception handling,
    which is why it is classified as Meltdown-type rather than Spectre-PHT.

## Walkthrough

A bounds-checked array access, where the out-of-bounds element is transiently
read and encoded into a [Flush+Reload](flush-reload.md) oracle:

```c
// Conceptual Meltdown-BND (MPX). Real PoCs: https://transient.fail/
// 'index' is out of bounds for 'data'; MPX bndcl/bndcu will raise #BR.
__builtin_ia32_bndcl(data, &data[index]);   // lower-bound check  -> #BR if OOB
__builtin_ia32_bndcu(data, &data[index]);   // upper-bound check  -> #BR if OOB
// transiently, before #BR retires:
uint8_t secret = data[index];                // out-of-bounds read
(void)probe[secret * 4096];                  // encode into cache state
// decode: time probe[i*4096]; fastest line index == leaked secret byte
```

1. **Trigger the bound check** on an out-of-bounds index with `bndcl`/`bndcu`.
2. **Transiently read + encode** the out-of-bounds byte into a 256-entry probe
   array during the pre-#BR window (handle/suppress the exception as in any
   Meltdown attack).
3. **Decode with Flush+Reload** — the cached probe line reveals the leaked byte.

??? example "Tested CPUs (from Canella et al.)"
    ```text
    Meltdown-BND (bnd / MPX) confirmed even on fully patched systems:
      - AMD Ryzen Threadripper 1920X      (still executable post-patch)
      - Intel i5-6200U  (Skylake, MPX)
      - Intel i7-8700K  (Coffee Lake)
      - Intel i7-8565U  (Whiskey Lake)
    Authors' result: current Meltdown mitigations only block attacks that cross
    the current privilege level — Meltdown-BND (same privilege) still worked.
    ```

!!! warning
    Because Meltdown-BND stays within the current privilege level, KPTI/KAISER —
    which target cross-privilege Meltdown-US — does **not** stop it. The paper
    explicitly reports it still ran on fully patched machines.

## Detection

No reliable victim-side signal; the read leaves no architectural trace. Static
analysis can flag MPX `bndcl`/`bndcu` sites that are followed by attacker-influenced
out-of-bounds accesses without a serializing barrier.

## Mitigation

- **Serializing barrier after the bound check.** Dong et al. recommend an
  `lfence` after MPX bounds-check instructions; Canella et al. note that with
  serializing instructions after a bounds check they could still leak on Intel
  and ARM through a single memory access via the TLB, so barriers are only a
  partial fix.
- **Avoid relying on MPX for security isolation.** Intel MPX has since been
  deprecated; do not treat `bndcl`/`bndcu` as a transient-execution-safe boundary.

## References

- [A Systematic Evaluation of Transient Execution Attacks and Defenses (Canella et al., USENIX Security 2019)](https://gruss.cc/files/transientsok.pdf)
- [arXiv:1811.05441 — A Systematic Evaluation of Transient Execution Attacks and Defenses](https://arxiv.org/abs/1811.05441)
- [transient.fail — classification tree and proofs-of-concept](https://transient.fail/)
