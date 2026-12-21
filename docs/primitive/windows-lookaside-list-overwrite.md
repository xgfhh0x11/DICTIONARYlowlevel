# Windows Lookaside List Overwrite

> Overwriting the singly-linked "next" pointer of a chunk on a classic-heap lookaside list so the next same-size allocation returns an attacker-chosen address — with no safe-unlink check to stop it.

## Mechanism

!!! note "The broken invariant"
    The classic heap keeps per-size **lookaside lists** (`HeapLookasideList`,
    sizes ≤ 1024 B) — a fast front-end cache of freed chunks. Unlike the
    doubly-linked free lists, lookaside lists are **singly-linked LIFO**: a pop is
    simply `head = head->Flink`, where the next pointer is stored in the freed
    chunk's body. There is **no Blink, and therefore no safe-unlinking consistency
    check is even possible** — the allocator trusts and returns whatever `Flink`
    points to.

An overflow into a chunk currently sitting on a lookaside list (or any corruption
of its next-pointer) makes the *next allocation of that size* return an
attacker-chosen address. This is often the most reliable classic primitive
precisely because no validation exists.

## Walkthrough

Conceptual reproduction (see Litchfield; lookaside lists are gone since Vista):

1. Drive allocations/frees so the target size class's lookaside list is populated
   and a corruptible chunk is at/near its head (see [heap grooming](heap-grooming-feng-shui.md)).
2. Overflow into that free chunk's body, overwriting its singly-linked next
   pointer (`Flink`) to an arbitrary address:

    ??? example "Representative logic (not a working exploit)"
        ```c
        chunk = Lookaside->Next;            // first pop = corrupted chunk
        Lookaside->Next = chunk->Flink;     // attacker-controlled
        // second pop returns attacker_ptr as a fresh allocation
        ```

3. Allocate twice from that size class: the first pop returns the corrupted chunk;
   the second returns the **attacker-controlled address** as a fresh allocation.
4. The program writes its data through that pointer (a controlled write), or you
   stage a fake object/vtable there (see [arbitrary write primitive](arbitrary-write-primitive.md)).

## Detection

- Allocations returning **addresses outside heap segments**.
- AVs in `RtlpAllocateFromHeapLookaside`.
- PageHeap catching corrupted lookaside entries.
- EDR noticing a small-allocation pointer landing on a stack/PEB/code page;
  crash dumps where a lookaside `Next` points to a non-heap address.

## Mitigation

- **Removal of lookaside lists entirely**: replaced by the
  [Low Fragmentation Heap](low-fragmentation-heap.md) as the default front end in
  Vista / Windows 7, which uses bucketed subsegments with encoded headers/cookies
  instead of a raw singly-linked next pointer.
- **Heap header encoding** (Vista+); **HeapEnableTerminationOnCorruption**; ASLR;
  later the [Segment Heap](segment-heap.md) (Win10).
- On pre-Vista, enabling the LFH / debug heap (which disables the lookaside) plus
  terminate-on-corruption were the practical defenses.

## References

- [Windows Heap Overflows — David Litchfield (Black Hat 2004)](https://brant-ruan.github.io/images/0day/54473267732EFADF62E7A8E13D2F0F7F.pdf)
- [Understanding the Low Fragmentation Heap — Chris Valasek (Black Hat USA 2010)](https://www.illmatics.com/Understanding_the_LFH.pdf)
