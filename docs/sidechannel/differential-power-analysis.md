# Differential Power Analysis

> Extracts secret keys by statistically correlating instantaneous power-consumption traces with key-dependent intermediate values (Kocher, Jaffe, Jun, CRYPTO 1999).

## Mechanism

A device's instantaneous power draw depends on the data and operations it processes — CMOS switching is proportional to the Hamming weight/distance of the manipulated bits. Simple Power Analysis (SPA) reads keys directly from one or a few traces by inspecting the operation sequence (e.g., square-vs-multiply in RSA). DPA is far more powerful.

!!! note
    DPA collects many traces over varying inputs and applies a difference-of-means test on a single target bit of a predicted intermediate (e.g., a DES S-box output). For the correct key guess the selection function sorts traces correctly and a spike appears in the differential trace; wrong guesses average to noise. This defeats the noise that would hide single-trace leakage, and it founded the modern side-channel field by making key recovery from DES smartcards practical.

## Walkthrough

1. **Instrument.** Insert a shunt resistor / current probe on the supply; capture power traces synchronized to encryption start.
2. **Collect.** Record `N` traces with random known plaintexts.
3. **Selection bit.** Choose `D` = one bit of an intermediate (e.g., DES round-1 S-box output) as a function of plaintext plus a 6-bit subkey guess.
4. **Partition.** For each of the 64 guesses, split traces by `D = 0` / `D = 1` and compute `mean(D=1) − mean(D=0)`.
5. **Select.** The guess with the largest differential peak is the correct subkey; repeat per S-box.

Modern practice often uses CPA (Hamming-weight model) in place of the single-bit difference-of-means.

## Mitigation

Masking / secret-sharing, hiding (constant-power/dual-rail logic, shuffling), noise injection, leakage-resilient designs, and supply decoupling.

## References

- [Differential Power Analysis — Kocher, Jaffe, Jun (CRYPTO 1999)](https://link.springer.com/chapter/10.1007/3-540-48405-1_25)
- [dblp record (KocherJJ99)](https://dblp.org/rec/conf/crypto/KocherJJ99.html)
