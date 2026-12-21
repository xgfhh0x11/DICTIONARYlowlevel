# PartitionAlloc double-free to arbitrary allocation

> Free a PartitionAlloc slot twice (or write its freelist `next` while it is free) so the bucket's freelist is steered to an attacker-chosen address, making a later same-size allocation land there.

## Mechanism

!!! note
    Each PartitionAlloc bucket hands out same-size slots from a singly-linked **freelist**
    threaded through the free slots themselves. The allocator's safety rests on the invariant
    that a live freelist is a well-formed, non-cyclic chain of *currently-free* slots. A
    **double-free** (or a [use-after-free.md](use-after-free.md) write into a freed slot)
    breaks that invariant: the same slot appears on the list while it is also reachable for
    overwrite, so the attacker can rewrite its encoded `next` pointer. Because the next
    allocation of that size simply pops the head and follows `next`, controlling the `next`
    value converts the lifetime bug into an **arbitrary-(constrained)-allocation** primitive —
    the classic [fastbin-dup.md](fastbin-dup.md) / [double-free.md](double-free.md) shape
    ported to PartitionAlloc, gated by its encoding and `IsWellFormed` checks.

## Walkthrough

Conceptual chain:

1. **Trigger / shape the bug.** Obtain a double-free or a dangling slot of a chosen bucket
   size, often after grooming with [heap-grooming-feng-shui.md](heap-grooming-feng-shui.md) so
   the victim object and attacker-controlled object share a bucket.
2. **Overwrite the encoded next.** While the slot is free, write a *consistent* encoded `next`
   (and shadow) pointing at the target — see
   [partitionalloc-freelist-pointer-encoding-bypass.md](partitionalloc-freelist-pointer-encoding-bypass.md).
   ```text
   free(slot); ... ; *(slot as freelist_entry).next = Transform(target)
   ```
3. **Drain to the target.** Repeatedly allocate that bucket size until the head reaches the
   forged entry; the allocation returns `target`.
4. **Build R/W or hijack.** Treat the returned region as a controlled object — typically to
   forge a length/backing-store field for [arbitrary-read-primitive.md](arbitrary-read-primitive.md)
   / [arbitrary-write-primitive.md](arbitrary-write-primitive.md), then a
   [function-pointer-overwrite.md](function-pointer-overwrite.md).

!!! warning
    PartitionAlloc adds **double-free detection** and same-SuperPage / metadata-avoidance
    checks, so a naive double-free aborts. Working variants pair the free with the encoding
    bypass and keep `target` inside the legal SuperPage region, or pivot through a thread cache
    ([partitionalloc-threadcache-freelist-corruption.md](partitionalloc-threadcache-freelist-corruption.md)).

??? example "Restoring stability"
    Real exploits re-point the freelist back to a sane slot after the controlled allocation so
    the allocator keeps running without crashing.

## Detection

- `FreelistCorruptionDetected()` / double-free `PA_CHECK` aborts in instrumented builds are a
  direct signal; collect and triage these renderer crash signatures.
- ASan/`*Scan` flags on reused or quarantined slots; allocations resolving to addresses
  outside their SuperPage's slot region.

## Mitigation

- BackupRefPtr quarantine ([backuprefptr-bypass.md](backuprefptr-bypass.md)) delays slot
  reuse; `*Scan` sweeps for dangling references; MTE-tagged builds fault on stale frees.
- Keep freelist shadow + double-free checks enabled; type/size partitioning prevents the
  attacker object and victim from co-residing.
- Guard pages and metadata confinement bound the reachable `target` set.

## References

- [PartitionAlloc design (freelist, double-free detection) — chromium.googlesource.com](https://chromium.googlesource.com/chromium/src/+/main/base/allocator/partition_allocator/PartitionAlloc.md)
- [PartitionAlloc freelist entry checks — chromium/src partition_freelist_entry.h](https://chromium.googlesource.com/chromium/src/+/main/base/allocator/partition_allocator/src/partition_alloc/partition_freelist_entry.h)
- [The Journey from exploiting PartitionAlloc to escaping the sandbox — blog.perfect.blue](https://blog.perfect.blue/Chromium-Fullchain)
