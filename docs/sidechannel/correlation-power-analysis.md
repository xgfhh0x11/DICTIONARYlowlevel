# Correlation Power Analysis

> Recovers a cryptographic key by correlating measured power traces against Hamming-weight/distance predictions for each key hypothesis (Brier, Clavier, Olivier, CHES 2004).

## Mechanism

A device's instantaneous power consumption depends on the data it manipulates. CPA models this leakage linearly as `W ≈ a·H(D ⊕ R) + b`, where `H` is the Hamming distance of an intermediate `D` to a reference state `R` (the Hamming-weight model is the special case `R = 0`).

!!! note
    For a chosen intermediate (e.g., the AES SBox output of `plaintext ⊕ key`), only a small key sub-portion is unknown — 256 guesses per byte. CPA computes the **Pearson correlation coefficient** between predicted leakage (one value per trace per key hypothesis) and the measured power samples across many traces. The correct hypothesis produces a sharp correlation peak because its prediction matches the real data-dependent power; wrong guesses correlate near zero. This is more robust and statistically principled than DPA's difference-of-means, exploiting the full linear relationship rather than a single bit.

## Walkthrough

1. **Collect.** Record `N` power traces while the device encrypts `N` known plaintexts; align them in time.
2. **Pick an intermediate.** After the first SBox: `v = SBox(p_i ⊕ k)` for plaintext byte `p_i` and key-byte guess `k`.
3. **Predict.** For each `k ∈ {0..255}` and trace `i`, compute `L[i,k] = HW(SBox(p_i ⊕ k))`.
4. **Correlate.** For each time sample `t`, compute Pearson `r` between column `L[·,k]` and the measured power at `t` across all traces.
5. **Select.** The `(k, t)` with maximum `|r|` reveals the key byte and the leakage moment. Repeat per byte.

A few hundred to a few thousand traces (scope or ChipWhisperer-style rig) typically suffice on unprotected AES.

## Mitigation

Masking (randomizing intermediates so HW is decorrelated from the key), hiding (shuffling, dummy operations, constant-power/dual-rail logic), and amplitude/temporal noise injection.

## References

- [Brier, Clavier, Olivier — Correlation Power Analysis with a Leakage Model (CHES 2004), DOI 10.1007/978-3-540-28632-5_2](https://doi.org/10.1007/978-3-540-28632-5_2)
- [Introduction to Power Analysis — CPA on AES](https://coastalwhite.github.io/intro-power-analysis/aes/cpa.html)
