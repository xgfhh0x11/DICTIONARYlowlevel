# Windows ListHead Overwrite

> Overwriting the FreeList / Lookaside **ListHead** anchors in the classic heap's base/control region so the allocator dereferences attacker-controlled list heads and returns a fake chunk.

## Mechanism

!!! note "The broken invariant"
    The `FreeList[]` head array and the lookaside (`HeapLookasideList`) head
    pointers live in the heap's base/control region (the `_HEAP` structure), **not**
    in individual chunk headers. The invariant the allocator relies on is that
    these control structures are trustworthy and are not validated against
    corruption — in the classic heap they sit at predictable (pre-ASLR) addresses.

An overflow or arbitrary write that reaches these **ListHead** structures lets the
attacker control the very anchors the allocator dereferences. Because an empty
`FreeList[n]` bucket head points back at itself, and the allocator dereferences
`ListHead->Flink` to satisfy a request, corrupting a head pointer directly poisons
allocation/free **without** needing an adjacent free chunk.

## Walkthrough

Conceptual reproduction (see McDonald & Valasek):

1. Obtain a write into the heap base region — a linear overflow from an early
   chunk, or a controlled write-4 from the
   [unlink](windows-heap-safe-unlinking-bypass.md) /
   [FreeList[0] insert](windows-freelist-0-insert-attack.md) /
   [lookaside](windows-lookaside-list-overwrite.md) primitives.
2. Overwrite a target `FreeList[n]` or lookaside list head's `Flink` to point at a
   fake chunk you control:

    ??? example "Representative logic (not a working exploit)"
        ```c
        ListHead->Flink = &fake_chunk;   // poison the anchor
        // ptr = ListHead->Flink  ->  allocator returns attacker_ptr
        ```

3. Request an allocation of the matching size class; the allocator returns your
   fake chunk address.
4. The caller writes user data through `ptr` (a controlled write), or you place a
   fake object / vtable there for type confusion (see
   [arbitrary write primitive](arbitrary-write-primitive.md)).

## Detection

- Heap base/control-structure corruption reported by `!heap -s` / PageHeap.
- Allocations returning **addresses outside any heap segment**.
- AVs deep in `RtlAllocateHeap` at the head dereference.
- EDR observing a write into the `_HEAP` control page followed by an allocation
  that returns a non-segment pointer.

## Mitigation

- **Heap base randomization (ASLR, Vista+)** removes the predictable target address.
- **Header/metadata and pointer encoding** of heap control fields (Vista/Win7).
- **HeapEnableTerminationOnCorruption** (see [validate heap integrity](../mitigation/validate-heap-integrity.md)).
- Structural changes in the [LFH](low-fragmentation-heap.md) / `_HEAP_LIST_LOOKUP`
  (Win7) and the [Segment Heap](segment-heap.md) (Win10) relocate and guard-page
  the metadata.

## References

- [Practical Windows XP/2003 Heap Exploitation — McDonald & Valasek (Black Hat USA 2009)](https://blackhat.com/presentations/bh-usa-09/MCDONALD/BHUSA09-McDonald-WindowsHeap-PAPER.pdf)
- [Windows Heap Overflows — David Litchfield (Black Hat 2004)](https://brant-ruan.github.io/images/0day/54473267732EFADF62E7A8E13D2F0F7F.pdf)
