# SoftTRR

> A software-only Target Row Refresh defense that tracks accesses to rows adjacent to page tables and refreshes the page-table row before enough activations accumulate to flip a bit.

## Mechanism

!!! note
    Hardware ChipTRR tracks only a bounded number of rows and is defeated by
    many-sided hammering. SoftTRR mimics TRR in software but protects an
    *unlimited* number of level-1 page-table (L1PT) rows. It tracks accesses to
    all rows *adjacent* to page-table rows and, once a per-row charge-leak counter
    crosses a threshold, refreshes the page-table row. The invariant: if the
    victim page-table row is refreshed before enough aggressor activations
    accumulate to flip a bit, integrity holds. Protecting page tables specifically
    blocks the most common Rowhammer privilege-escalation path (flipping a PTE to
    gain control of physical memory).

## Walkthrough

SoftTRR repurposes the MMU page-fault path to count adjacent-row accesses
without modifying kernel source:

- It sets an unused **reserved bit (bit 51)** in the leaf PTEs that point at pages
  adjacent to a protected L1PT row. Linux does not check leaf-PTE reserved bits.
- An access to such a page raises a **RSVD page fault**, caught by a hooked
  `do_page_fault`, which increments the `leak_count` of the neighbouring L1PT row,
  clears the reserved bit to let the access proceed, and re-arms it later via a
  periodic timer.
- When a row's count crosses the threshold, the page-table row is refreshed.

```text
threshold = timer_intr x (count_limit - 1)
  derived from threshold = tRC x #ACT, with tRC ~= 50 ns and #ACT ~= 20K
  set threshold = 1 ms to guarantee no flip within the window
protects rows up to 6 rows away from aggressors (the largest observed blast radius)
```

??? example "Implementation and evaluation"
    - Loadable kernel module, ~2320 SLOC, no kernel-source changes; uses
      red-black trees plus a dynamically growing PTE ring buffer.
    - Performance overhead ~0.8% average on SPECint 2006 (comparable to CATT/CTA;
      ZebRAM is 4-5%).
    - Defeats three real attacks — Memory Spray, CATTmew, and PThammer — with no
      bit flips after hours of hammering.

## Mitigation

SoftTRR is itself a *defense*. Its limitation is scope: it protects page tables
(and configurable nearby rows), not arbitrary data; attacks that corrupt other
security-sensitive objects, or that hammer rows beyond the configured blast
radius, remain out of scope.

## References

- [SoftTRR: Protect Page Tables Against RowHammer Attacks using Software-only Target Row Refresh (USENIX ATC 2022, arXiv:2102.10269)](https://arxiv.org/pdf/2102.10269)
- [SoftTRR (USENIX ATC 2022 presentation page)](https://www.usenix.org/conference/atc22/presentation/zhang-zhi)
