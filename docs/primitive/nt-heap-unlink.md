# NT Heap unlink

> Overwriting the Flink/Blink pointers of a free chunk on the legacy Windows NT heap so the freelist unlink operation performs an attacker-controlled write-what-where.

## Mechanism

The classic Windows NT heap (pre-Vista `FreeList[]`, and the lookaside lists) keeps free chunks in doubly linked lists. Each free block begins with an `_HEAP_ENTRY` header followed by a `_LIST_ENTRY` containing **`Flink`** (forward) and **`Blink`** (back) pointers to neighbouring free blocks. When a block is taken off a freelist — during allocation, or during `RtlpCoalesceFreeBlocks` when adjacent free blocks merge — the heap manager unlinks it.

!!! note
    The vulnerable invariant is that `Flink` and `Blink` of a free block are trusted to point at genuine list neighbours. The unlink is, in effect:

    ```c
    // remove entry E from the doubly linked freelist
    E->Blink->Flink = E->Flink;   // *(Blink + 0) = Flink
    E->Flink->Blink = E->Blink;   // *(Flink + 4) = Blink   (x86)
    ```

    If a heap overflow lets the attacker overwrite a free chunk's `Flink` and `Blink`, then when that chunk is unlinked the first store writes the value `Flink` to address `Blink` (offset by the `_LIST_ENTRY` position). Setting `Blink = target_address` and `Flink = value` yields a controlled 4-byte write — the classic **write-4 / write-what-where** primitive. A common target is a function pointer or a lookaside/exception-handler pointer that is later called.

## Walkthrough

The exploitation flow against a vulnerable allocator (e.g. a custom heap or pre-XP-SP2 NT heap) is:

1. **Groom** the freelist so a controllable buffer sits immediately before a free chunk whose header you can reach by overflowing.
2. **Overflow** the adjacent chunk's `_HEAP_ENTRY` + `_LIST_ENTRY`, setting:
   - `Flink` = the value you want written (often a pointer to your payload / shellcode), and
   - `Blink` = `target_addr` (e.g. a function pointer slot, minus the field offset).
3. **Trigger the unlink** by causing that chunk to be allocated or coalesced. The unlink store `*(Blink) = Flink` plants your value.

```text
Free chunk freelist entry (x86), before/after overwrite:

  [ _HEAP_ENTRY (8 bytes) ][ Flink (4) ][ Blink (4) ][ free data... ]
                              |            |
            attacker sets ----+            +---- attacker sets
            Flink = VALUE                  Blink = TARGET-4

  on unlink:  *(TARGET-4 + 4) = VALUE   ->   write VALUE into TARGET
```

!!! warning
    On modern Windows this primitive is mostly historical. The plain freelist-unlink write-4 was killed by **Safe Unlinking**, plus header cookies, the Low Fragmentation Heap, and the Segment Heap. Treat this entry as the conceptual root of Windows unlink-style attacks; current targets require defeating those mitigations or pivoting to LFH/Segment Heap techniques.

## Detection

- Heap integrity validation (`HeapSetInformation` with `HeapEnableTerminationOnCorruption`, gflags `+hpa` page heap) faulting on a malformed `_LIST_ENTRY` during unlink.
- A `_HEAP_ENTRY` whose header cookie does not validate, or a `Flink`/`Blink` pair that fails the bidirectional consistency check.

## Mitigation

- **Safe Unlinking** (introduced in Windows XP SP2 / Server 2003): before unlinking, the heap manager verifies `E->Flink->Blink == E` and `E->Blink->Flink == E`; a mismatch aborts/terminates instead of writing. This forces the attacker to forge pointers satisfying both checks simultaneously.
- Header **encoding/cookies** on `_HEAP_ENTRY` detect blind overflows of the chunk header.
- The **Low Fragmentation Heap** and (Windows 8+/10) **Segment Heap** change allocation layout and metadata so the classic freelist unlink no longer applies.

## References

- [FuzzySecurity — Heap Overflows For Humans 103 (NT heap freelist exploitation)](https://fuzzysecurity.com/tutorials/mr_me/5.html)
- [heap-exploitation (dhavalkapil) — Unlink Exploit (generic unlink / safe unlinking)](https://heap-exploitation.dhavalkapil.com/attacks/unlink_exploit)
- [Windows Heap Exploitation — From Heap Overflow to Arbitrary R/W](https://mrt4ntr4.github.io/Windows-Heap-Exploitation-dadadb/)
