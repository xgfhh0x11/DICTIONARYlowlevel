# Windows LFH FreeListInUse Bitmap Flip

> Desynchronising the allocator's busy/free bitmap (classic `FreeListInUse` summary or LFH `BusyBitmap`) so its accounting is wrong, producing a stale list-head dereference or a double-allocation/overlap.

## Mechanism

!!! note "The broken invariant"
    The allocator keeps a busy/free **bitmap**; the invariant is that each bit
    faithfully reflects real block state. Two variants exist.

    - **Classic NT heap `FreeListInUse`** (128-bit summary, XP/2003): bit *N*
      means "`FreeList[N]` is non-empty," maintained by an XOR **toggle**
      (`FreeListInUse[idx] ^= (1 << bit)`). Corrupting a freed chunk's size field
      makes the allocator toggle the **wrong** size-class bit; flipping an empty
      class to "1" makes it dereference the list-head sentinel as if it were a
      real chunk → a controlled pointer (historically routed at `RtlCommitRoutine`).
    - **LFH / Segment-Heap `BusyBitmap`** (`RTL_BITMAP` in the subsegment; the
      Segment Heap uses 2 bits/block — BUSY + UNUSED-BYTES): corrupting the bitmap
      word so a live block's BUSY bit reads 0 makes the allocator re-hand-out a
      still-live block → **double allocation / overlap**.

## Walkthrough

Conceptual reproduction (see FuzzySecurity and the Segment Heap internals writeups):

1. Groom to a deterministic FreeList / subsegment state (LFH: activate and densely
   fill — see [LFH bucket grooming](lfh-bucket-grooming.md)).
2. Obtain a corruption primitive (overflow or UAF) reaching the size field
   (classic) or the bitmap word/header (LFH).
3. **Desync** the ledger:

    ??? example "Representative logic (not a working exploit)"
        ```c
        FreeListInUse[wrong_idx] ^= (1 << bit);   // classic: flip wrong class
        // or, on LFH/Segment Heap:
        clear_busy_bit(&subseg.BusyBitmap, target_block);
        ```

4. Re-allocate — the allocator trusts the false ledger and returns the target.
5. Spray a differently-typed object into the alias for a leak or arbitrary write
   (see [overlapping chunks](overlapping-chunks.md)).

## Detection

- PageHeap / Application Verifier — overlap writes fault.
- `HeapValidate` failures and `STATUS_HEAP_CORRUPTION` from `RtlAllocateHeap` /
  `RtlpLowFragHeapAllocFromContext`.
- WER/EDR signatures in `RtlpLogHeapFailure`, `RtlpLfhBlockBitmapAllocate`;
  double-free assertions.
- The **same address returned by two allocations**; anomalous LFH-activation runs.

## Mitigation

- XP SP2+ heap cookies + header encoding harden the size/header input to the flip.
- Vista+ safe unlinking and removal of the exploitable summary-bitmap shortcut.
- **HeapEnableTerminationOnCorruption** (see [validate heap integrity](../mitigation/validate-heap-integrity.md)).
- Windows 8 → 19H1 randomized in-subsegment allocation
  (`RtlpLfhBlockBitmapAllocate` FreeHint + randomized free-block pick), per-block
  BUSY/UNUSED-BYTES validation, and guard pages; GS/ASLR/CFG raise control-flow cost.

## References

- [Heap Overflows For Humans 103 — FuzzySecurity](https://fuzzysecurity.com/tutorials/mr_me/5.html)
- [Windows 10 Segment Heap Internals — Mark Vincent Yason (Black Hat USA 2016, mirror)](https://github.com/datntsec/WINDOWS-10-SEGMENT-HEAP-INTERNALS/blob/master/README.md)
- [Understanding the Low Fragmentation Heap (Black Hat USA 2010, InfoconDB)](https://infocondb.org/con/black-hat/black-hat-usa-2010/understanding-the-low-fragmentation-heap-from-allocation-to-exploitation)
