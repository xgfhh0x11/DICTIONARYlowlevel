# Windows LFH FreeEntryOffset overwrite

> Overwriting the encoded `FreeEntryOffset` "next free" cursor inside a pre-Win8 LFH block so the next allocation from that bucket is redirected to an attacker-chosen, overlapping slot.

## Mechanism

!!! note "The broken invariant"
    On the pre-Windows 8 LFH, each block's encoded `_HEAP_ENTRY` carries a
    `FreeEntryOffset` — the per-block "next free" cursor. The allocator derives
    the next chunk as `UserBlocks + FreeEntryOffset * granularity`, with
    bookkeeping in the subsegment `_INTERLOCK_SEQ`. The invariant is that this
    free cursor is allocator-private and trustworthy.

A linear overflow that reaches past the small header into an adjacent block's
encoded `_HEAP_ENTRY` rewrites `FreeEntryOffset`, so the **next allocation from
that bucket** is redirected to an attacker-chosen slot, producing
[overlapping chunks](overlapping-chunks.md) / controlled placement. The
`_HEAP_ENTRY` is XOR-obfuscated with the per-heap `RtlpLFHKey`; to plant a
*specific* offset (rather than just crash) the attacker must leak the
key/keystream or rely on a surviving partial overwrite.

## Walkthrough

Conceptual reproduction (see Valasek's LFH analysis):

1. Force **LFH activation** for the bucket (see [LFH bucket grooming](lfh-bucket-grooming.md)).
2. Free/realloc to place the overflow source immediately before the victim block.
3. Recover the encoding (leak `RtlpLFHKey` or a known encoded header) so a desired
   offset re-encodes correctly.
4. Overflow the victim's encoded `_HEAP_ENTRY` so the decoded next-free offset
   points to a chosen slot:

    ??? example "Representative logic (not a working exploit)"
        ```c
        // next = UserBlocks + FreeEntryOffset * granularity
        encoded_entry.FreeEntryOffset = encode(chosen_slot, RtlpLFHKey);
        ```

5. Reclaim from the bucket and spray a differently-typed object into the overlap
   for read/write or type confusion.

## Detection

- PageHeap / Application Verifier catches the overflow (note: enabling them
  *disables* the real LFH, so this is a test-time signal only).
- `STATUS_HEAP_CORRUPTION` (`0xC0000374`) from a decode-checksum failure under
  terminate-on-corruption.
- WER/EDR faults in `RtlpLowFragHeapAllocFromContext` / `RtlpLogHeapFailure`.
- A burst of same-size allocations (grooming) plus size-class free/realloc churn
  immediately preceding a crash.

## Mitigation

- `_HEAP_ENTRY` / LFH **encoding + header checksum** — a blind overwrite fails decode.
- **Windows 8 redesign no longer uses `FreeEntryOffset`**: block selection is
  bitmap-based with randomized allocation order, BlockZones integrity checks, and
  guard pages between UserBlocks.
- **HeapEnableTerminationOnCorruption**; the [Segment Heap](segment-heap.md)
  front end on Windows 10+.

## References

- [Low-fragmentation Heap — Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/memory/low-fragmentation-heap)
- [Understanding the Low Fragmentation Heap — Chris Valasek (Black Hat USA 2010)](https://www.illmatics.com/Understanding_the_LFH.pdf)
