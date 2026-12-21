# Knock-Knock

> Black-box, platform-agnostic recovery of a system's undocumented physical-to-DRAM address mapping by modelling it as a linear function over GF(2) and solving for the bank-mask basis in polynomial time from row-buffer-conflict timing.

## Mechanism

!!! note "DRAM address scrambling is linear over GF(2) — so invert it"
    Modern SoCs scramble physical addresses into DRAM (channel/rank/bank/row)
    using **undocumented linear address functions**. Knock-Knock's insight is that
    because these functions are **linear over the finite field GF(2)** (each
    bank-selecting bit is an XOR of physical-address bits), the whole mapping can
    be cast as a matrix problem. If you can observe which pairs of physical
    addresses land in the **same bank**, you can build a constraint matrix and
    compute its **nullspace** to recover the **bank-mask basis** — the set of
    XOR masks that define bank addressing — in **polynomial time**, instead of the
    exponential search used by earlier ad-hoc methods.

    The "same bank?" observation comes from **row-buffer conflict timing**: two
    addresses in the same bank but different rows force row-buffer
    open/close/reopen, so accessing them alternately is measurably slower than
    addresses in different banks. This timing fingerprint is the only signal
    needed — no datasheets, no debug interface — which is what makes it black-box
    and platform-agnostic.

It is a rigorous formalisation of [DRAM bank/row addressing reverse-engineering](dram-bank-row-addressing-reverse-engineering.md)
built on [row-buffer conflict timing](row-buffer-conflict-timing.md), and it
feeds any same-bank attack (double-sided / many-sided Rowhammer, DRAMA channels).

## Walkthrough

**1. Data generation (on the target).** Time alternating accesses between many
physical-address pairs to label which pairs conflict in the same bank.

```text
for pairs (p_i, p_j):
    t = time_alternating_access(p_i, p_j)
    label conflict if t > threshold   # row-buffer conflict -> same bank
build matrix M of physical-address vectors + conflict labels
```

**2. Reversing (offline).** Solve the GF(2) system: compute the nullspace of the
constructed matrix to obtain the bank-addressing matrix / mask basis.

```text
nullspace(M) over GF(2)  ->  bank-mask basis
=> closed-form function: physical address -> bank index
```

**3. Use the mapping.** Generate same-bank, row-adjacent address sets directly
for hammering or for cross-CPU DRAMA-style covert/side channels.

??? example "Reported result"
    ```text
    model:    linear over GF(2); polynomial-time bank-mask recovery
    inputs:   only row-buffer-conflict timing (black-box)
    accuracy: ~99% across embedded and server systems, in minutes
    ```

!!! warning "Assumes (mostly) linear scrambling"
    The clean GF(2) inversion relies on the mapping being linear. Non-linear or
    keyed scramblers would break the closed-form nullspace approach, though many
    deployed SoC mappings are in fact linear XOR functions.

## Mitigation

- **Non-linear / keyed address scrambling** would defeat the linear solver.
- DRAM-level Rowhammer defenses (TRR, increased refresh, ECC) still apply to the
  *downstream* attacks that consume the recovered mapping.

## References

- *Knock-Knock: Black-Box, Platform-Agnostic DRAM Address-Mapping Reverse Engineering.* arXiv 2509.19568 — <https://arxiv.org/abs/2509.19568>
- *Knock-Knock* (Microarchitecture Security Conference, uASC) — <https://ojs.ub.rub.de/index.php/uASC/article/view/12711>
