# NT Heap (backend allocator)

> The legacy Windows back-end user-mode heap (`_HEAP`, encoded `_HEAP_ENTRY` chunks, doubly-linked free lists) that serves what the LFH front-end does not.

## Mechanism

!!! note "What it is"
    The back-end NT Heap is managed by the `_HEAP` structure. Free chunks are tracked
    via `BlocksIndex` (a `_HEAP_LIST_LOOKUP`) pointing to **ListHints** and a
    `ListHead` of doubly-linked free chunks. The "1st BlocksIndex" manages chunks below
    0x400 bytes; the "2nd" manages `0x400–0x4000` (16k). Each chunk carries an 8-byte
    `_HEAP_ENTRY` header (first 4 bytes encoded). Allocations above the
    `VirtualMemoryThreshold` go to virtual-alloc'd blocks. A `ListHint->Blink` carrying
    a `_HEAP_BUCKET` signals that the LFH front-end is active for that size.

## Walkthrough

This is a definitional entry plus the historic attack/mitigation arc (per Microsoft's
MSRC analysis):

- **Classic attack:** corrupt the `Flink`/`Blink` of a free chunk so that **unlinking**
  during coalescing/allocation performs an attacker-controlled write — the "unlink
  write-4 primitive."
- **Safe unlinking (XP SP2 / 2003 SP1):** before unlinking, verify
  `E->F->B == E->B->F == E`, ensuring list pointers are mutually consistent — defeats
  the arbitrary write.
- **Header cookie (XP SP2):** an 8-bit random value added to each heap-entry header,
  validated on free.
- **Header encoding (Vista / 2008 / Win7):** the heap-entry header is XOR'd with a
  per-heap/per-process random value; cookie checks expanded to more fields/places.

??? example "Residual exposure"
    Yason notes Segment Heap backend blocks "do not have a guard page after them,
    allowing an overflow to corrupt adjacent" backend blocks — adjacency overflow
    remains a concern even with encoded headers.

## Detection

- Page-heap / GFlags / Application Verifier (full-page heap places guard pages and
  validates headers); free-list integrity assertions.
- ETW heap-corruption events; "termination on corruption" acts as a fail-closed signal;
  crash-dump triage showing failed safe-unlink or cookie checks.

## Mitigation

- Safe unlinking, encoded `_HEAP_ENTRY` headers, header cookies, heap-base ASLR
  (~5 bits), non-deterministic allocation, **termination-on-heap-corruption**, and
  removal of legacy exploitable structures (lookaside/array lists).
- For modern code: enable Segment Heap where applicable; isolated heaps; guard pages
  for VS/LFH subsegments.

## References

- [Microsoft MSRC — Preventing the exploitation of user mode heap corruption vulnerabilities (2009)](https://www.microsoft.com/en-us/msrc/blog/2009/08/preventing-the-exploitation-of-user-mode-heap-corruption-vulnerabilities)
- [Chris Valasek — Understanding the Low Fragmentation Heap (Black Hat USA 2010)](https://www.illmatics.com/Understanding_the_LFH.pdf)
- [Mark Vincent Yason — Windows 10 Segment Heap Internals (Black Hat USA 2016)](https://blackhat.com/docs/us-16/materials/us-16-Yason-Windows-10-Segment-Heap-Internals-wp.pdf)
