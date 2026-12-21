# ZebRAM

> A software-only Rowhammer defense that interleaves every data row with an unused "guard" row, so hammer-induced flips can only land in memory the system does not trust.

## Mechanism

!!! note
    Rowhammer flips bits in a victim DRAM row when physically adjacent rows are
    activated at high frequency. ZebRAM's invariant: **if no row holding live data is
    ever physically adjacent to another data row, a hammer-induced flip can only land
    in a guard row that holds nothing trusted.** It enforces this by interleaving every
    data row with a guard row that absorbs flips — a placement property, so it covers
    *all* Rowhammer variants regardless of access pattern. The layout is realized
    entirely in software using CPU virtualization extensions to transparently control
    where data lands in physical DRAM, with **no hardware changes**.

ZebRAM is a **defense**, not an attack. Per the paper it is "the only known method to
protect against all forms of Rowhammer."

## Walkthrough

From Konoth et al., USENIX OSDI 2018 (VUSec). Conceptual design:

1. A thin hypervisor/virtualization layer intercepts the guest-physical to
   host-physical DRAM mapping.
2. Physical rows are partitioned into a **safe** set (every other row) and an
   **unsafe/guard** set (the rows between them).
3. Live application/OS data is placed only in safe rows, so each data row's physical
   neighbors are guard rows.
4. Hammering guard rows can only flip bits inside other guard rows — never trusted data.
5. To avoid wasting the guard half, ZebRAM exposes the unsafe rows as an
   **integrity-checked (and optionally compressed) swap device**; pages spilled there
   are checksum-verified on read-back, so a flip in swap is *detected* rather than
   silently trusted.

!!! note
    The cost is the capacity/performance tradeoff of reserving guard rows, partly
    recovered by repurposing them as swap. The exact per-benchmark overhead figures are
    in the paper's evaluation; treat any specific percentage as paper-dependent.

## Detection

Not applicable as an attack. As a defense, ZebRAM converts otherwise-silent corruption
in its swap region into a detectable integrity-check failure.

## Mitigation

ZebRAM *is* the mitigation: it defends against all Rowhammer variants (single/double-
sided, page-table corruption, key/pointer/instruction corruption) by construction,
because protection is a layout invariant rather than a pattern-specific filter, and it
runs on commodity CPUs via virtualization extensions with no firmware change.

## References

- [ZebRAM: Comprehensive and Compatible Software Protection Against Rowhammer Attacks (USENIX OSDI 2018)](https://www.usenix.org/conference/osdi18/presentation/konoth)
- [ZebRAM (VU research record)](https://research.vu.nl/en/publications/zebram-comprehensive-and-compatible-software-protection-against-r)
