# LFH grooming

> Make Low Fragmentation Heap allocation deterministic by activating the bucket, defragmenting, and forcing a fresh hole-free subsegment.

## Mechanism

!!! note "The idea"
    Because the LFH packs same-size allocations contiguously inside a
    UserBlock/subsegment, an attacker who controls allocation/free of objects of a
    target size can shape the layout so a corruptible object sits adjacent to a victim.
    Grooming has three conceptual phases: **activate** the bucket, **defragment** (fill
    holes), and **place** adjacent. None of this corrupts metadata by itself — it makes
    a *subsequent* overflow or UAF land predictably.

## Walkthrough

High-level, from Valasek's "Activating the LFH" and "Defragmentation" sections:

1. **Activate the bucket** by issuing the threshold count of same-size allocations
   (>= 0x12 on the NT Heap; >= 17 active on the Segment Heap) — commonly by allocating
   attacker-controllable objects (e.g. DOM objects).
2. **Account for fragmentation:** a reused subsegment will not be clean, so some
   defragmentation must ensure the overflow source ends up adjacent to the target.
3. **Fill the holes:** make enough allocations to completely exhaust the UserBlocks
   (`Depth == 0x0`); this forces the heap manager to create a **new SubSegment with no
   holes** — a fresh region gives predictable adjacency.
4. **Place** the victim/vulnerable objects into the now-contiguous region, then trigger
   the bug.

## Detection

- Telemetry for bursts of identical-size allocations followed by frees; abnormal
  same-size allocation counts from script-driven contexts.
- ETW heap events; GFlags page-heap / Application Verifier in QA; anomalous working-set
  growth.

## Mitigation

- Segment Heap **LFH allocation randomization** defeats deterministic free-list reuse.
- **Heap address randomization** (ASLR) and **guard pages** on larger subsegments
  reduce reliable adjacency.
- Isolated heaps for sensitive object types.

## References

- [Chris Valasek — Understanding the Low Fragmentation Heap (Black Hat USA 2010)](https://www.illmatics.com/Understanding_the_LFH.pdf)
- [Mark Vincent Yason — Windows 10 Segment Heap Internals (Black Hat USA 2016)](https://blackhat.com/docs/us-16/materials/us-16-Yason-Windows-10-Segment-Heap-Internals-wp.pdf)
