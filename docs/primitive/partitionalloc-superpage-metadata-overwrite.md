# PartitionAlloc SuperPage metadata overwrite

> Reach and corrupt the out-of-line per-SuperPage metadata (the 32-byte `SlotSpanMetadata` / extent entries that describe slot spans and freelists) so the allocator's own bookkeeping hands the attacker a controlled allocation.

## Mechanism

!!! note
    A PartitionAlloc **SuperPage** is a 2 MiB region whose first and last partition pages are
    inaccessible guard pages; a system page inside the front guard holds the **metadata array**
    — one 32-byte `SlotSpanMetadata` (or `SubsequentPageMetadata`) per partition page,
    describing each slot span's freelist head, free count, and bucket. PartitionAlloc keeps this
    metadata **out-of-line** (not interleaved with user data) and guard-page-protected precisely
    so a linear user-data overflow cannot reach it. The technique crosses that boundary by a
    *non-linear* route: the metadata's location is **derived deterministically from any slot
    address** (mask off the SuperPage base, index the metadata area). An attacker who leaks one
    slot pointer therefore computes the metadata address, and a primitive that can write *there*
    (e.g. a forged allocation that lands on the metadata, per
    [partitionalloc-double-free-to-arbitrary-allocation.md](partitionalloc-double-free-to-arbitrary-allocation.md))
    overwrites the freelist head the allocator trusts — turning bookkeeping into an
    attacker-chosen allocation.

## Walkthrough

Conceptual chain (modeled on the public 0CTF Chromium writeup):

1. **Leak a slot pointer.** Via UAF read, obtain an in-slot (encoded) pointer; decode it to
   recover the SuperPage base and the metadata-area offset.
   ```text
   superpage = slot_addr & ~(2MiB-1)
   metadata  = superpage + metadata_area_offset   // derived, not adjacent
   ```
2. **Aim an allocation at metadata.** Use a freelist-poisoning primitive
   ([partitionalloc-freelist-pointer-encoding-bypass.md](partitionalloc-freelist-pointer-encoding-bypass.md))
   so a same-size allocation returns a chunk overlapping the metadata array.
3. **Rewrite the freelist head.** Overwrite the targeted `SlotSpanMetadata`'s freelist pointer
   (the public writeup notes the allocator performs an "unlink" and adopts the attacker-written
   value); the next allocation is now served from an attacker-chosen address.
4. **Promote to R/W.** Allocate over a victim object to forge length/pointer fields for
   [arbitrary-read-primitive.md](arbitrary-read-primitive.md) /
   [arbitrary-write-primitive.md](arbitrary-write-primitive.md), and read the module base from
   pointers inside the metadata block.

!!! warning
    Guard pages stop *linear* overflow into metadata; this path instead **derives and writes**
    the metadata address through an existing allocation primitive, so the defense it evades is
    spatial isolation, not the integrity checks on the freelist value itself.

## Detection

- Guard-page faults bracketing the metadata system page; crashes whose faulting address lands
  in a SuperPage's front metadata region.
- `FreelistCorruptionDetected()` / `IsWellFormed()` aborts when a metadata-derived freelist
  entry fails same-SuperPage or metadata-avoidance checks; ASan/`*Scan` reports.

## Mitigation

- Out-of-line, guard-page-bounded metadata is the baseline; keep freelist shadow checks and
  metadata-avoidance validation (`IsWellFormed`) enabled so a forged head is rejected.
- BackupRefPtr quarantine ([backuprefptr-bypass.md](backuprefptr-bypass.md)) and `*Scan` raise
  the cost of obtaining the prerequisite allocation primitive; MTE-tagged builds fault on
  metadata-overlapping reuse.
- ASLR over SuperPage placement and not embedding module pointers in reachable metadata reduce
  leak value.

## References

- [PartitionAlloc design (SuperPages, metadata, guard pages) — chromium.googlesource.com](https://chromium.googlesource.com/chromium/src/+/main/base/allocator/partition_allocator/PartitionAlloc.md)
- [The Journey from exploiting PartitionAlloc to escaping the sandbox — blog.perfect.blue](https://blog.perfect.blue/Chromium-Fullchain)
