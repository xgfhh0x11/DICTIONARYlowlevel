# PartitionAlloc ThreadCache freelist corruption

> Corrupting the encoded next-pointer of a per-thread freelist slot in Chrome's PartitionAlloc so a subsequent allocation is returned at an attacker-influenced address.

## Mechanism

PartitionAlloc keeps most allocator bookkeeping in an out-of-line metadata region
guarded by guard pages, so linear overflows cannot reach it. The one exception is the
*freelist pointer*: free slots in a slot span are chained as a singly-linked list whose
`next` pointer lives at the start of each free slot, inline with user data. The
per-thread `ThreadCache` batches these slots to satisfy allocations without taking the
central partition lock. If a bug lets an attacker write into a free slot, they can edit
that inline `next` pointer and steer the chain.

!!! note
    The crossed boundary is *allocator integrity*: a slot's contents are user-owned
    while live, but the same bytes become trusted freelist metadata once freed. A
    use-after-free or overflow that mutates a freed slot's first word therefore lets
    an attacker dictate where the next `malloc`-equivalent hands back memory. To raise
    the bar, PartitionAlloc encodes the pointer (byte-reversed on little-endian so a
    partial overwrite destroys rather than redirects it) and stores an
    independently-encoded *shadow* copy next to it; the two must agree on unlink or the
    process is killed. Corruption is thus only useful when the attacker can compute
    both the encoded value and its matching shadow — see the encoding-defeat path in
    [backuprefptr-bypass.md](backuprefptr-bypass.md) and
    [use-after-free.md](use-after-free.md).

## Walkthrough

High-level steps a public write-up follows:

1. Find a UAF or OOB write that lands in a freed PartitionAlloc slot of a chosen size
   class (objects of the same bucket size are groomed together —
   [heap-grooming-feng-shui.md](heap-grooming-feng-shui.md)).
2. Overwrite the freed slot's first word — the encoded `next` pointer — and, if the
   build enforces it, the adjacent shadow so the consistency check passes.

   ```c
   // conceptual: freed slot's inline next-pointer is now attacker data
   free_slot->encoded_next = encode(target);   // encoding/shadow must be satisfied
   ```
3. Drive enough same-size allocations to walk the poisoned chain; one allocation is
   returned overlapping a sensitive object, yielding type confusion / arbitrary R/W.

??? example "Where the inline pointer lives"
    Each free slot stores its successor at offset 0; the ThreadCache list head sits in
    out-of-line metadata. Only the inline successor is reachable by data corruption,
    which is exactly why partial-overwrite encoding and the shadow exist.

!!! warning
    Modern Chrome layers `BackupRefPtr` (MiraclePtr) and pointer encoding on top of
    this, so a naive single-pointer overwrite typically faults rather than redirecting.

## Detection

- Process crashes inside PartitionAlloc on encoded-pointer/shadow mismatch (the
  allocator deliberately aborts).
- Renderer crash telemetry showing faults dereferencing byte-reversed-looking
  addresses, or ASan `heap-use-after-free` / `heap-buffer-overflow` reports in fuzzing.
- Anomalous same-size allocation bursts followed by control-flow anomalies.

## Mitigation

- Keep Chromium current: freelist encoding, shadow pointers, out-of-line guarded
  metadata, and BackupRefPtr are the in-tree defenses.
- Build/test with ASan and PartitionAlloc's own `CHECK`/`PA_CHECK` consistency checks
  enabled; consider hardened forks for research builds.
- Fix the root UAF/OOB; the freelist write is only a downstream consequence.

## References

- [PartitionAlloc Design (chromium.googlesource.com)](https://chromium.googlesource.com/chromium/src/+/master/base/allocator/partition_allocator/PartitionAlloc.md)
- [Exploiting the libwebp Vulnerability, Part 2: Diving into Chrome Blink (DarkNavy)](https://www.darknavy.org/blog/exploiting_the_libwebp_vulnerability_part_2/)
