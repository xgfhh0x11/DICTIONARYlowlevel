# PartitionAlloc cross-bucket overflow

> Use a linear heap overflow that crosses from one PartitionAlloc bucket's slot span into adjacent memory (a neighbouring slot span / different-size object) to corrupt an object the size-isolation design tried to keep separate.

## Mechanism

!!! note
    PartitionAlloc segregates allocations by **bucket** (size class), so same-size slots cluster
    in dedicated slot spans and different sizes normally never neighbour each other — the
    explicit goal is that a linear overflow cannot reach a differently-typed/sized victim, and
    guard pages stop overflow into per-page metadata. A **cross-bucket overflow** is the case
    where an out-of-bounds write nonetheless reaches memory belonging to a *different* bucket or
    slot span: large/odd-sized buckets can be laid adjacent within or across SuperPages, and a
    long enough OOB write (as in the libwebp `huffman_tables` overflow) spills past its own
    slot span into a neighbouring allocation. The boundary crossed is PartitionAlloc's
    **size/type isolation invariant**: once the write lands in a foreign object, the attacker
    corrupts a field — a refcount, a length, or the only in-band metadata left, the freelist
    `next` pointer.

## Walkthrough

Conceptual chain (modeled on the public libwebp/Blink writeup):

1. **Place the victim adjacent.** Groom so a useful victim object follows the overflowing
   allocation's slot span ([heap-grooming-feng-shui.md](heap-grooming-feng-shui.md),
   [allocation-primitive-shaping.md](allocation-primitive-shaping.md)); thread-cache draining
   may be needed to land a ThreadPool object next to the source.
2. **Overflow across the boundary.** Drive the OOB write far enough to reach the neighbour.
   ```text
   [ source slot span (bucket A) ][ neighbour (bucket B) ]
            OOB write ───────────────────▶ corrupts B's field
   ```
3. **Corrupt a pivot field.** Public chains corrupted a `ref_count_` (turning OOB into a UAF),
   or a length/backing-store field, or a freed slot's freelist pointer
   ([partitionalloc-freelist-pointer-encoding-bypass.md](partitionalloc-freelist-pointer-encoding-bypass.md)).
4. **Escalate.** Leverage the corrupted object for [arbitrary-read-primitive.md](arbitrary-read-primitive.md)
   / [arbitrary-write-primitive.md](arbitrary-write-primitive.md) and eventual control-flow
   hijack.

!!! warning
    Because buckets isolate sizes, attackers cannot freely pick the neighbour — they engineer
    the layout so the *reachable* neighbour is itself exploitable, or pivot to a freelist
    pointer (the residual in-band metadata) to obtain
    [partitionalloc-double-free-to-arbitrary-allocation.md](partitionalloc-double-free-to-arbitrary-allocation.md).

## Detection

- Guard-page faults at SuperPage/slot-span boundaries; renderer crashes whose faulting write
  straddles two allocations.
- ASan/`*Scan` heap-buffer-overflow reports naming a source bucket and a different-bucket
  victim; integrity aborts when a corrupted freelist entry later fails `IsWellFormed()`.

## Mitigation

- Per-size/type partitioning + guard pages are the primary defense; keep slot-span padding and
  ship MTE-tagged builds so cross-slot writes fault.
- BackupRefPtr ([backuprefptr-bypass.md](backuprefptr-bypass.md)) blunts the OOB→UAF pivot;
  bounds-checked containers and fixing the root OOB remove the primitive.
- `*Scan` and freelist shadow checks catch the downstream freelist corruption.

## References

- [PartitionAlloc design (buckets, slot spans, guard pages) — chromium.googlesource.com](https://chromium.googlesource.com/chromium/src/+/main/base/allocator/partition_allocator/PartitionAlloc.md)
- [Exploiting the libwebp Vulnerability, Part 2: Diving into Chrome Blink — DARKNAVY](https://www.darknavy.org/blog/exploiting_the_libwebp_vulnerability_part_2/)
