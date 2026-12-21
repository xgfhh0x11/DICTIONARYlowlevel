# Low Fragmentation Heap (LFH)

> The Windows user-mode front-end allocator that packs same-size allocations into per-bucket UserBlocks for speed and low fragmentation.

## Mechanism

!!! note "What it is"
    The LFH is a **front-end allocator** sitting in front of the back-end heap to
    reduce fragmentation for small, frequently-used sizes. On the classic **NT Heap**
    (Valasek) it is the only front-end manager: requests are bucketed by
    `_HEAP_BUCKET.SizeIndex`, and each active bucket is backed by a
    `_HEAP_SUBSEGMENT` whose `UserBlocks` field points to a `_HEAP_USERDATA_HEADER`
    holding the array of fixed-size blocks. The free position is tracked by an
    `_INTERLOCK_SEQ` (`Depth` = free count, `FreeEntryOffset`); the next free block
    address = `UserBlocks + FreeEntryOffset * 0x8`, and each free block stores the next
    offset in its first 2 user-writable bytes — a singly-linked free-index chain.

On the **Segment Heap** (Windows 10, Yason) the LFH is one of four components and
services commonly-used requests `<= 16,368 (0x3FF0)` bytes, tracking state via a
per-block **bitmap** (2 bits/block) rather than per-block headers, with
`_HEAP_LFH_CONTEXT` / `_HEAP_LFH_BUCKET` / `_HEAP_LFH_SUBSEGMENT` structures.

## Walkthrough

This is a definitional entry; the security-relevant facts:

- **Activation threshold (NT Heap):** "The LFH can be activated by making at least
  **0x12** consecutive allocations of the same size (or **0x11** if previously
  activated)." The heuristic counter increments on allocation and decrements on free,
  so frees can prevent activation.
- **Activation threshold (Segment Heap):** the **17th active allocation** for a
  bucket's size activates it; alternatively **2,040 allocation requests** of that size
  activate it regardless of intervening frees.
- **Randomization (Win8+/Win10):** in the Segment Heap "the selection of a clear BUSY
  bit is randomized" — freed-then-reallocated blocks are not returned in a
  deterministic order.

??? example "Why attackers care"
    Because the LFH packs same-size allocations contiguously, controlling alloc/free
    of a target size lets an attacker shape adjacency (see `lfh-grooming`,
    `lfh-userblocks-manipulation`).

## Detection

- Bursts of identical-size allocations followed by frees (spray signatures), especially
  from script-driven contexts (browser DOM/JS).
- Page-heap / GFlags / Application Verifier in test environments; ETW heap events.

## Mitigation

- Segment Heap **LFH allocation randomization** defeats deterministic free-block reuse.
- Heap address randomization (ASLR) and guard pages on subsegments raise grooming cost.
- Isolated heaps for sensitive object types so they never share a bucket with
  attacker-controllable buffers.

## References

- [Chris Valasek — Understanding the Low Fragmentation Heap (Black Hat USA 2010)](https://www.illmatics.com/Understanding_the_LFH.pdf)
- [Mark Vincent Yason — Windows 10 Segment Heap Internals (Black Hat USA 2016)](https://blackhat.com/docs/us-16/materials/us-16-Yason-Windows-10-Segment-Heap-Internals-wp.pdf)
