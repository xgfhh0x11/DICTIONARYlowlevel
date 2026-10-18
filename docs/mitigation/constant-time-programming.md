# Constant-time programming

> Eliminate secret-dependent timing by ensuring control flow, memory addresses, and instruction latencies never depend on secret data.

## Mechanism

!!! note
    A timing side channel leaks whenever execution time correlates with a
    secret, so the constant-time discipline forbids three things on secret data:
    secret-dependent **conditional branches** (the predictor/I-cache reveal which
    path ran), secret-dependent **memory addresses** (table indices leak via the
    data cache), and **variable-latency instructions** on secrets (integer
    division, variable-distance shifts, some multiplies). Instead, both arms of a
    conditional are computed unconditionally and combined with a bitmask derived
    from the secret, and table lookups are replaced by masked scans of all
    entries.

The discipline must hold at the **machine-code** level, not just source, because
optimizing compilers may legally reintroduce a branch.

## Walkthrough

The canonical branchless select and full-width mask derivation:

```c
/* mask = 0xFFFFFFFF if select-a, 0x0 if select-b (computed branchlessly) */
uint32_t ct_select(uint32_t mask, uint32_t a, uint32_t b) {
    return (a & mask) | (b & ~mask);
}
/* full-width mask from a 1/0 condition, no branch: */
uint32_t mask = (uint32_t)0 - (uint32_t)cond;   /* {0,1} -> {0x0, 0xFFFFFFFF} */
```

BearSSL's coding rules: use **unsigned** types (defined wraparound, no UB),
avoid C booleans in favor of full-width control words (`0xFFFFFFFF` / `0`), and
gate results with control flags (`br_ccopy()` for constant-time copy).

Verification tooling:

- **dudect** — statistical leakage detector; runs Welch's t-test on timing,
  flags leakage when `|t| > ~10` (no code model needed).
- **ctgrind** — Valgrind/Memcheck patch: mark secrets "uninitialized"; any branch
  or address derived from them triggers a Memcheck error.
- **ct-verif** — formally proves a function's trace is independent of secrets.

!!! warning
    The compiler can defeat you: BearSSL documents GCC at high optimization
    removing subtractions used to implement an unsigned comparison. Inspect the
    emitted assembly — but that only tells you what *one* compiler version did.

## Detection

Run dudect/ctgrind in CI. For hardware-level leaks (below), source-level tools
are blind; detection requires microarchitectural testing or vendor advisories.

## Mitigation

The guarantee assumes the hardware is data-oblivious. The **Data
Memory-dependent Prefetcher (DMP)** breaks this: GoFetch (USENIX Security 2024)
showed Apple M-series DMPs dereference in-memory values that *look like
pointers*, generating secret-dependent accesses "on the victim's behalf" — it
extracted keys from constant-time OpenSSL DH, Go RSA, Kyber, and Dilithium on
M1/M2. Mitigations: Apple **DIT** / Intel **DOIT** data-independent-timing bits
(M3 / Raptor Lake), or ciphertext blinding. Related:
prefetch-side-channel KASLR break.

## References

- [BearSSL — Constant-Time Crypto](https://www.bearssl.org/constanttime.html)
- [GoFetch: Breaking Constant-Time Cryptographic Implementations Using DMPs (USENIX Security 2024)](https://gofetch.fail/)
