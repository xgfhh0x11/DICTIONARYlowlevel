# PartitionAlloc freelist pointer encoding bypass

> Defeat PartitionAlloc's encoded/shadowed freelist `next` pointers so a corrupted free slot still yields an attacker-chosen allocation address, despite the transform and `IsWellFormed` sanity checks.

## Mechanism

!!! note
    A free PartitionAlloc slot stores its singly-linked `next` pointer **in the slot body**,
    not as plain memory. The value is passed through a reversible **transform** (on
    little-endian builds, a byte-order reversal / pool-offset encoding) and, when shadow
    checking is enabled, a **shadow field** holds the bitwise-inverted encoding. The intent is
    twofold: (a) an encoded pointer dereferenced as-is faults, and (b) a *partial* linear
    overwrite of the low bytes corrupts the encoding so it no longer decodes to a valid slot,
    which `FreelistEntry::IsWellFormed()` rejects (`FreelistCorruptionDetected()`). The
    invariant the attacker must satisfy to bypass this is therefore not secrecy of a random
    cookie but **internal consistency**: the encoding is a deterministic transform of the
    pointer (no per-slot random key on classic builds), so an attacker who can write the
    *full* encoded value — and a matching shadow — produces a "well-formed" entry that passes
    all checks and redirects the next allocation.

## Walkthrough

Conceptual steps:

1. **Recover the encoding.** Leak any in-slot `next` value (e.g. via UAF read) and invert the
   known transform — on little-endian builds this is the byte-swap — to learn the plaintext
   slot address, SuperPage base, and offsets.
2. **Forge a consistent entry.** Compute `Transform(target)` and, if the build uses a shadow,
   also the inverted shadow, so `IsWellFormed()` sees a self-consistent pair.
   ```text
   encoded = Transform(target_addr)        // byte-swap / pool-offset
   shadow  = ~encoded                       // shadow must match
   // write {encoded, shadow} into the freed slot body
   ```
3. **Stay in-bounds.** The checks also require the decoded next to lie in the *same SuperPage*
   (for non-thread-cache lists) and not in metadata; choose a `target` that satisfies those
   constraints, or pivot via a thread-cache list which may cross SuperPage boundaries.
4. **Reallocate.** The corrupted entry feeds the bucket's freelist, so the subsequent
   same-size allocation returns `target` — see
   [partitionalloc-double-free-to-arbitrary-allocation.md](partitionalloc-double-free-to-arbitrary-allocation.md).

!!! warning
    This is the PartitionAlloc analogue of [tcache-poisoning.md](tcache-poisoning.md) /
    [freelist-poisoning.md](../kernel/freelist-poisoning.md): the encoding raises the bar (full
    overwrite + shadow + same-SuperPage), but it is *obfuscation plus integrity checks*, not a
    keyed MAC, so a sufficiently informed write reconstructs a valid entry.

## Detection

- Instrumented/`PA_DCHECK` builds abort in `FreelistCorruptionDetected()` / `IsWellFormed()`
  when an entry fails the shadow, alignment, metadata, or same-SuperPage checks — a crash
  signature worth alerting on.
- Renderer crashes that decode to non-slot or metadata addresses, and ASan reports on freed
  slots, indicate freelist tampering.

## Mitigation

- Keep `PA_CONFIG` freelist shadow checks and `*Scan` enabled; ship MTE/tagged builds where
  available so reused slots fault.
- Prefer keyed/randomized freelist encodings over deterministic transforms, and combine with
  BackupRefPtr ([backuprefptr-bypass.md](backuprefptr-bypass.md)) quarantine so freed slots
  are not immediately reusable.
- Guard pages around metadata and SuperPage-confinement checks limit where a forged pointer
  can point.

## References

- [PartitionAlloc freelist entry encoding & IsWellFormed — chromium/src partition_freelist_entry.h](https://chromium.googlesource.com/chromium/src/+/main/base/allocator/partition_allocator/src/partition_alloc/partition_freelist_entry.h)
- [PartitionAlloc design — chromium.googlesource.com](https://chromium.googlesource.com/chromium/src/+/main/base/allocator/partition_allocator/PartitionAlloc.md)
- [The Journey from exploiting PartitionAlloc to escaping the sandbox — blog.perfect.blue](https://blog.perfect.blue/Chromium-Fullchain)
