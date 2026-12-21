# Backend freelist (FreeLists) manipulation

> Steer the Windows NT backend heap by corrupting the `FreeLists[]` `_HEAP_FREE_ENTRY` lists and `FreeListsInUseBitmap` so a controlled chunk is returned (or unlinked) by the next allocation.

## Mechanism

!!! note
    The legacy NT backend allocator services a request from an array of dedicated free
    lists: `FreeLists[128]` (`_LIST_ENTRY` heads at heap offset `+0x178`). Index *n* holds
    free blocks of size *n* granularity units; `FreeList[0]` is special — it holds every
    block `>= 1024` bytes, sorted, with `Flink` = smallest and `Blink` = largest. A fast
    `FreeListsInUseBitmap` records which dedicated lists are non-empty so the allocator can
    scan for the next larger list. The invariant: the allocator trusts that
    `FreeLists[size].Blink` returns a real free block and that the bitmap matches reality.
    By corrupting a free entry's `Flink`/`Blink` (or the bitmap) an attacker controls
    **which address** the allocator hands back, enabling chunk overlap / fake-chunk return,
    and historically the unlink write (see [heap-entry-unlink.md](heap-entry-unlink.md)).

## Walkthrough

Allocation path (conceptual):

```c
/* exact-fit dedicated list */
if (!IsListEmpty(&FreeLists[size]))
    block = FreeLists[size].Blink;     /* return the last entry */
else {
    /* scan bitmap for next larger non-empty list */
    idx = scan_FreeListsInUseBitmap(size);
    block = FreeLists[idx].Blink;      /* split it */
}
/* on emptying a dedicated list, clear its in-use bit */
FreeListsInUseBitmap[size >> 3] ^= vBitMask;
```

Steering it:

1. Use a heap overflow / write to overwrite the `Blink` of `FreeLists[size]` (or of a
   free entry on that list) so it points at attacker-shaped fake-chunk memory.
2. Request a size that hits that list — the allocator returns your fake chunk address,
   yielding a controlled write target / overlapping allocation.
3. Alternatively desynchronize `FreeListsInUseBitmap` from the actual lists to force the
   scanner into an attacker-prepared larger list.

!!! warning
    On pre-XP-SP2 heaps the same corrupted `Flink`/`Blink` also produces the unlink
    write-4. Safe unlinking validates the splice but does **not** by itself stop the
    "return a fake chunk" steering, which only needs `Blink` to point at controlled memory
    that survives subsequent use.

## Detection

- Page heap / Application Verifier free-list consistency checks; heap corruption events.
- Allocations returning addresses outside any heap segment.

## Mitigation

- Vista+ encoded `_HEAP_ENTRY` headers, safe unlinking, and the Low-Fragmentation Heap
  front-end (`low-fragmentation-heap`) servicing most small requests so the backend lists
  are touched less.

## References

- [Practical Windows XP/2003 Heap Exploitation — McDonald & Valasek, Black Hat USA 2009](https://blackhat.com/presentations/bh-usa-09/MCDONALD/BHUSA09-McDonald-WindowsHeap-PAPER.pdf)
