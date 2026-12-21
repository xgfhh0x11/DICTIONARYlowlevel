# Windows LFH BlockStride / FirstAllocationOffset Corruption

> Corrupting the subsegment geometry fields the LFH uses to *compute* the next allocation address, so the allocator returns an attacker-displaced, out-of-bounds pointer.

## Mechanism

!!! note "The broken invariant"
    The Low Fragmentation Heap serves same-size requests from a **UserBlocks**
    region (`_HEAP_USERDATA_HEADER`) described by a `_HEAP_SUBSEGMENT`. Rather than
    pulling a stored pointer, the LFH *computes* the next block:

    ```text
    next = UserBlocks_base + FirstAllocationOffset + BlockStride * index
    ```

    The invariant is that `FirstAllocationOffset` and `BlockStride` honestly bound
    the region. A linear overflow into the subsegment metadata that alters either
    field makes this multiply-and-add return an **out-of-bounds / attacker-displaced
    pointer**, which the program then writes into — a controlled write with no
    free-list unlink required.

The per-heap `RtlpLFHKey` matters: subsegment back-pointers (and, on Windows 8.1+,
the geometry fields themselves) are XOR-encoded, so a blind overwrite without the
key fails the consistency check rather than producing a usable offset.

## Walkthrough

Conceptual reproduction (see Rapid7 and Valasek public writeups):

1. Issue enough same-size allocations (~18) to **activate the LFH** for the
   bucket (see [LFH bucket grooming](lfh-bucket-grooming.md)).
2. Groom an overflowable chunk adjacent to the subsegment metadata
   (see [LFH UserBlocks manipulation](lfh-userblocks-manipulation.md)).
3. Overflow `FirstAllocationOffset` / `BlockStride`:

    ??? example "Representative logic (not a working exploit)"
        ```c
        overflow_into(&subseg.BlockStride, value);   // poison the stride
        // next = base + FirstAllocationOffset + BlockStride * index  -> OOB
        ```

4. Request one more block — the allocator returns the displaced pointer.
5. Write through it to land on an adjacent object's vtable / function pointer.

On hardened builds this additionally needs an info leak to forge encoded fields
and to beat allocation-order randomization.

## Detection

- Full PageHeap (`gflags /p /enable img /full`) faults at the overflow site.
- Metadata failures raise `STATUS_HEAP_CORRUPTION` /
  `FAST_FAIL_HEAP_METADATA_CORRUPTION` (kernel bugcheck `0x13A`).
- WinDbg `!heap` / `dt _HEAP_SUBSEGMENT` showing a stride/offset that does not
  bound the chunk.
- EDR/WER clustering on heap fast-fails in `ntdll` LFH routines; allocations
  returned outside any tracked segment.

## Mitigation

- **Windows 8.1+ encodes** `FirstAllocationOffset` and `BlockStride`.
- **Windows 8+ LFH allocation-order randomization** breaks deterministic indexing
  (Rapid7 measured offset predictability falling from ~97.8% on Win7 to ~6% on Win10).
- Random `RtlpLFHKey` + encoded back-pointers; guard pages on large
  allocations/subsegments.
- **HeapEnableTerminationOnCorruption** (default for modern processes);
  the 19H1 [Segment Heap](segment-heap.md) for many system processes.

## References

- [Software defense: mitigating heap corruption vulnerabilities — Microsoft MSRC (2013)](https://www.microsoft.com/en-us/msrc/blog/2013/10/software-defense-mitigating-heap-corruption-vulnerabilities/)
- [Heap Overflow Exploitation on Windows 10 Explained — Rapid7 (2019)](https://www.rapid7.com/blog/post/2019/06/12/heap-overflow-exploitation-on-windows-10-explained/)
- [_HEAP_SUBSEGMENT structure — Vergilius Project](https://www.vergiliusproject.com/kernels/x86/windows-xp/sp3/_HEAP_SUBSEGMENT)
