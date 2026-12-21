# Windows FreeList[0] Insert Attack

> Corrupting the Flink/Blink of an oversize free chunk so that the sorted insertion into the classic heap's `FreeList[0]` performs an attacker-controlled pointer write.

## Mechanism

!!! note "The broken invariant"
    The classic (pre-Vista) Windows back-end heap keeps 128 doubly-linked
    `FreeList[]` buckets. `FreeList[1]`–`FreeList[127]` hold exact-size free
    chunks (8–1024 bytes, index × 8). `FreeList[0]` is the special **oversize**
    list holding every free chunk larger than 1024 bytes, kept **sorted by size**.

    When a freed or coalesced oversize chunk is *inserted* into `FreeList[0]`,
    the allocator walks the sorted list and splices the new entry between two
    neighbours, executing writes of the form
    `entry->Blink->Flink = entry` and `entry->Flink->Blink = entry`.
    The invariant the allocator relies on is that the `Flink`/`Blink` stored in
    a chunk header are valid heap addresses pointing at real list neighbours.

A heap overflow that corrupts an adjacent free chunk's header lets the attacker
control the `Flink`/`Blink` used during insertion, turning a benign list splice
into a controlled pointer write. Historically this technique survived the
XP SP2 *safe-unlink* hardening because the **insertion** code path was distinct
from the unlink path and was not initially covered by the consistency check.

## Walkthrough

High-level, conceptual reproduction drawn from the public Litchfield / McDonald &
Valasek writeups (classic heap, now fully mitigated):

1. **Groom** so a freed oversize (>1024 B) chunk sits next to an
   attacker-writable buffer (see [heap grooming](heap-grooming-feng-shui.md)).
2. **Overflow** into the neighbour chunk header, setting its list pointers to
   attacker values (`Flink = fake`, `Blink = target`).
3. **Trigger** an allocation/free that causes the corrupted chunk to be inserted
   into `FreeList[0]`.
4. During the sorted splice the allocator writes the entry's address into
   `*(Blink + Flink_offset)` — conceptually a write-what-where:

    ??? example "Representative logic (not a working exploit)"
        ```c
        // sorted insertion splice — both neighbour pointers are attacker-controlled
        corrupted->Blink->Flink = corrupted;   // *(controlled_ptr) = value
        ```

5. Aim the write at a function pointer, the PEB lock routine, or an exception
   handler to gain control (see [arbitrary write primitive](arbitrary-write-primitive.md)).

## Detection

- Access violations writing to **non-heap addresses** inside
  `ntdll!RtlpInsertFreeBlock` / `RtlAllocateHeap`.
- `STATUS_HEAP_CORRUPTION` (`0xC0000374`) and PageHeap/GFlags faults raised on
  heap list operations.
- EDR telemetry of a process writing into its own `.data`, PEB, or function-pointer
  regions immediately after heap activity.
- Crash dumps showing `FreeList[0]` link pointers that do not reference heap memory
  (`!heap -x`, `!analyze`).

## Mitigation

- **Heap header cookie/encoding** (single-byte cookie XP SP2; full XOR header
  encoding Vista+) — link fields can no longer be forged blindly.
- **HeapEnableTerminationOnCorruption** — terminate the process on a detected
  inconsistency instead of continuing.
- **Structural removal**: Windows 7 replaced the legacy `FreeList[]` array with
  `_HEAP_LIST_LOOKUP` / size-bucketed `ListHints` and made the
  [LFH](low-fragmentation-heap.md) the default front end, eliminating the original
  structure; the Windows 10 [Segment Heap](segment-heap.md) uses encoded metadata
  and guard pages.

## References

- [Windows Heap Overflows — David Litchfield (Black Hat 2004)](https://brant-ruan.github.io/images/0day/54473267732EFADF62E7A8E13D2F0F7F.pdf)
- [Practical Windows XP/2003 Heap Exploitation — McDonald & Valasek (Black Hat USA 2009)](https://blackhat.com/presentations/bh-usa-09/MCDONALD/BHUSA09-McDonald-WindowsHeap-PAPER.pdf)
