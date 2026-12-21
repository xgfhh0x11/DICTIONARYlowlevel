# LFH bucket grooming

> Groom one specific LFH size-class bucket so a controllable object lands adjacent to a same-size victim.

## Mechanism

!!! note "The invariant exploited"
    The LFH partitions allocations into **buckets keyed by size class** (NT Heap:
    `_HEAP_BUCKET.SizeIndex`; Segment Heap: `LfhContext.Buckets`, an array of per-size
    `_HEAP_LFH_BUCKET`). Two allocations only share a UserBlock/subsegment if they fall
    in the **same bucket**. Therefore grooming must be performed **per specific size
    class**: the attacker chooses the bucket that the vulnerable object and the victim
    object both occupy (they must be the same size class), then sprays that exact size.

## Walkthrough

High-level, from Valasek and Yason:

1. Identify the byte size (after header rounding) of the *vulnerable* object and pick a
   *victim* object that rounds into the **same bucket** (Valasek's example uses a
   0x30-byte / 0x6-block bucket, `SegmentInfo[0x6]`).
2. Spray that size class to activate the bucket and exhaust holes (see `lfh-grooming`),
   so the subsegment is densely packed with same-size blocks.
3. Interleave/replace so a controllable object lands **immediately before** the victim
   within the contiguous run (Segment Heap groups one size per LFH subsegment; the NT
   Heap packs by `FreeEntryOffset * 0x8` stride).
4. Trigger the bug so the overflow/UAF reaches the adjacent same-size victim.

## Detection

- Spray concentrated on one unusual size class (a single hot bucket dominating
  allocations); per-size allocation-rate anomalies.
- Page-heap / Application Verifier in QA to catch same-size adjacency overflows; crash
  bucketing showing corruption of a neighbouring same-size object.

## Mitigation

- **Isolated / segregated heaps** so sensitive object types never share a bucket with
  attacker-controllable buffers (type isolation).
- LFH allocation randomization (Segment Heap) breaks deterministic same-size reuse.
- Guard pages bound runaway same-size overflows; size-class-specific hardening.

## References

- [Chris Valasek — Understanding the Low Fragmentation Heap (Black Hat USA 2010)](https://www.illmatics.com/Understanding_the_LFH.pdf)
- [Mark Vincent Yason — Windows 10 Segment Heap Internals (Black Hat USA 2016)](https://blackhat.com/docs/us-16/materials/us-16-Yason-Windows-10-Segment-Heap-Internals-wp.pdf)
