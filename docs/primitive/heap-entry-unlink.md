# _HEAP_ENTRY unlink

> Corrupt the `Flink`/`Blink` of a free `_HEAP_ENTRY` on the Windows NT backend heap so the doubly-linked-list splice during allocation/coalescing performs an arbitrary write.

## Mechanism

!!! note
    The Windows NT backend (legacy) heap keeps free blocks on doubly-linked free lists
    threaded through each block's `_HEAP_ENTRY` header (`Flink`/`Blink`). When a block is
    taken off a list — during allocation, or when two neighbours coalesce — the allocator
    performs the textbook unlink splice
    `prev->Flink = next; next->Blink = prev;`. If an attacker controls the `Flink` and
    `Blink` of a soon-to-be-unlinked block, the splice becomes a "write-4": the value at
    `Flink` is written to `Blink+offset` and vice-versa — an arbitrary 4-byte write to an
    attacker-chosen address. The invariant broken is *list integrity*: the allocator
    historically trusted that `Flink`/`Blink` still point at valid list neighbours.

## Walkthrough

The classic write primitive, conceptually:

```c
/* unlink(block): remove block from its free list */
nextblock = block->Flink;   /* attacker-controlled */
prevblock = block->Blink;   /* attacker-controlled */
prevblock->Flink = nextblock;   /* *(Blink+0) = Flink  -> WRITE */
nextblock->Blink = prevblock;   /* *(Flink+4) = Blink  -> WRITE */
```

Setting `block->Blink = target_addr` and `block->Flink = value` writes `value` to
`target_addr` (classic targets: a function pointer table, `PEB` lock routine,
`UnhandledExceptionFilter`, or another heap's structures).

Triggering it:

1. Overflow into an adjacent free block's `_HEAP_ENTRY` to plant controlled
   `Flink`/`Blink` (the overflow source is the bug; this primitive is the consequence).
2. Cause that free block to be unlinked — allocate a request that lands on its size
   class, or free a neighbour so coalescing pulls it off `FreeList`.

!!! warning
    Windows XP SP2 / Server 2003 SP1 added **safe unlinking**, which validates the list
    before splicing:
    ```c
    if (block->Flink->Blink != block || block->Blink->Flink != block)
        RtlpHeapReportCorruption(...);   /* refuse the splice */
    else { /* perform splice */ }
    ```
    The naive write-4 is dead on patched heaps; bypasses require also controlling the
    forward/back pointers of the *neighbour* entries so the consistency check passes.

## Detection

- Heap corruption telemetry (`RtlpHeapReportCorruption`, GFlags `+hpa` page heap),
  application-verifier breaks on inconsistent free lists.
- Crashes inside `RtlAllocateHeap`/`RtlpCoalesceFreeBlocks` writing to non-heap addresses.

## Mitigation

- Safe unlinking (XP SP2+), heap header cookies/encoding (Vista+ `_HEAP_ENTRY`
  encoding), and the Low-Fragmentation Heap front-end which changed the allocation path.
- Backend FreeList manipulation (see [backend-freelist-manipulation.md](backend-freelist-manipulation.md))
  remains a related, sometimes still-viable steering primitive.

## References

- [Practical Windows XP/2003 Heap Exploitation — McDonald & Valasek, Black Hat USA 2009](https://blackhat.com/presentations/bh-usa-09/MCDONALD/BHUSA09-McDonald-WindowsHeap-PAPER.pdf)
