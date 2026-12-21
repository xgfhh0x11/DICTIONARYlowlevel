# Windows Heap Safe Unlinking Bypass

> The classic "write-4" unlink primitive — forging a free chunk's Flink/Blink so coalesce/unlink yields a write-what-where — and the techniques that defeat Microsoft's safe-unlink consistency check.

## Mechanism

!!! note "The broken invariant"
    When a free chunk is removed from a doubly-linked free list (during
    coalescing of adjacent free blocks, or allocation from a list), the classic
    `RtlpUnlinkFreeBlock`-style operation runs the textbook unlink:

    ```c
    Blink->Flink = Flink;   //  *(Blink + 0) = Flink
    Flink->Blink = Blink;   //  *(Flink + 4) = Blink
    ```

    With `Flink`/`Blink` attacker-controlled this is the classic **write-4 /
    write-what-where**. The invariant: the unlink trusts that a node's neighbours
    point back at it.

**Safe Unlinking** (XP SP2, hardened Windows 7/8) adds the validation
`Flink->Blink == entry && Blink->Flink == entry` *before* performing the writes —
it requires the list segment to be internally consistent. The bypasses exploit
the fact that this check only validates the **single** chunk being unlinked.

## Walkthrough

Conceptual reproduction drawn from the public Litchfield and McDonald & Valasek
material (classic heap, fully mitigated today):

1. **Overflow** a free chunk's header so `Flink ≈ &target` and `Blink = &value`
   (see [heap buffer overflow](heap-buffer-overflow.md)).
2. **Trigger** the unlink — allocate that chunk, or coalesce it with a neighbour
   on free (see [unsafe unlink](unsafe-unlink.md) and [heap-entry unlink](heap-entry-unlink.md)).
3. The unlink writes the attacker value into `target`.

??? example "Bypassing the safe-unlink check (conceptual)"
    - **Forge a self-consistent pair** in memory you already control, so a fake
      `Flink`/`Blink` genuinely point at each other and at the entry —
      `Flink->Blink == Blink->Flink == entry` then holds.
    - **Attack a code path that skips the check** entirely, e.g. the
      [FreeList[0] insert](windows-freelist-0-insert-attack.md) splice or the
      [lookaside list](windows-lookaside-list-overwrite.md) pop.
    - On XP SP2, abuse the fact that early unsafe-unlink *detection did not
      terminate* the process, leaving a corrupted-but-usable heap.

## Detection

- AVs in `RtlpUnlinkFreeBlock` / `RtlpCoalesceFreeBlocks`; `0xC0000374`
  heap-corruption bugchecks.
- Double-free / coalesce anomalies under PageHeap.
- EDR flags a write-what-where landing on a function pointer, SEH chain, or
  `_PEB->FastPebLock`.
- Mismatched `Flink->Blink` / `Blink->Flink` visible in `!heap -v` validation.

## Mitigation

- **Safe Unlinking** (XP SP2; hardened Windows 7/8 with encoded headers so the
  pointers themselves cannot be trivially forged).
- **Heap header cookie / XOR encoding** (Vista+) raises forging cost.
- **HeapEnableTerminationOnCorruption** — stop rather than continue on a detected
  inconsistency (see [validate heap integrity](../mitigation/validate-heap-integrity.md)).
- The Windows 10 [Segment Heap](segment-heap.md) uses a different metadata layout
  with encoded headers and guard pages.

## References

- [Windows Heap Overflows — David Litchfield (Black Hat 2004)](https://brant-ruan.github.io/images/0day/54473267732EFADF62E7A8E13D2F0F7F.pdf)
- [Practical Windows XP/2003 Heap Exploitation — McDonald & Valasek (Black Hat USA 2009)](https://blackhat.com/presentations/bh-usa-09/MCDONALD/BHUSA09-McDonald-WindowsHeap-PAPER.pdf)
