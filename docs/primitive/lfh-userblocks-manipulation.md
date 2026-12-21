# LFH UserBlocks manipulation

> Corrupt the unverified per-block `FreeEntryOffset` in a `_HEAP_USERDATA_HEADER` so a later allocation lands on a chosen address.

## Mechanism

!!! note "The invariant being broken (NT Heap)"
    A `_HEAP_SUBSEGMENT` (`UserBlocks : Ptr32 _HEAP_USERDATA_HEADER`) points to the
    `_HEAP_USERDATA_HEADER` prefixing the array of LFH blocks. Key fields are the
    `SubSegment` back-pointer and `FreeEntryOffset` — "a 2-byte integer [that], when
    added to the address of the `_HEAP_USERDATA_HEADER`, results in a pointer to the
    next location for freeing or allocating" (next block = `UserBlocks +
    FreeEntryOffset * 0x8`). Crucially, for each LFH block the *next free offset is
    stored in the first 2 bytes of user-writable data*, and "the chunk headers aren't
    verified on allocations." That trust is the boundary crossed.

## Walkthrough

High-level, from Valasek's "FreeEntryOffset Overwrite" / "SubSegment Overwrite":

1. Groom the bucket so a controllable block sits adjacent to a free LFH block (see
   `lfh-bucket-grooming`).
2. Overflow into the adjacent block. "With at least a 0x9 (0xA preferred) byte
   overwrite, you can influence the value of `NextOffset`, affecting an allocation
   made directly afterwards."
3. A later `HeapAlloc` of that size returns a pointer to an **attacker-chosen offset**
   (up to `0xFFFF * 0x8` forward range), placing a fresh allocation on top of a victim
   object (the paper grooms an array of C++ objects with a vtable as victim).
4. The fresh "allocation" overlaps the victim; the program's own writes then corrupt
   the victim's pointers. (Conceptual only.)

!!! warning "Segment Heap closes this"
    The Win10 Segment Heap LFH removes the per-block free-offset-in-userdata design: it
    uses a **block bitmap** (no per-block header to corrupt), and "the `BlockOffsets`
    and the encoded offset field in the LFH subsegment header are encoded using the LFH
    key and the LFH subsegment address."

## Detection

- Page-heap / Application Verifier to catch overflows into LFH block metadata.
- Allocations returning addresses outside the expected subsegment range; allocator
  self-consistency assertions.
- Crash signatures where a fresh allocation overlaps a live object.

## Mitigation

- Segment Heap **encoding of `BlockOffsets` / offset fields with the LFH key +
  subsegment address**; **LFH allocation randomization**.
- **Guard pages** on LFH subsegments to stop sequential overflow into neighbours.
- Isolated heaps; LFH `FirstAllocationOffset` / `BlockStride` encoding (Windows 8.1).

## References

- [Chris Valasek — Understanding the Low Fragmentation Heap (Black Hat USA 2010)](https://www.illmatics.com/Understanding_the_LFH.pdf)
- [Mark Vincent Yason — Windows 10 Segment Heap Internals (Black Hat USA 2016)](https://blackhat.com/docs/us-16/materials/us-16-Yason-Windows-10-Segment-Heap-Internals-wp.pdf)
- [Zhenhua Liu — Advanced Heap Manipulation in Windows 8 (Black Hat EU 2013, via Corelan)](https://www.corelan.be/index.php/2013/03/15/blackhateu2013-day2-advanced-heap-manipulation-in-windows-8/)
