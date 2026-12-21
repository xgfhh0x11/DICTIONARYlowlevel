# Heap overflow to arbitrary read/write

> Escalate a linear heap overflow into a controlled read/write by corrupting an adjacent object's length field (OOB read) or pointer field (write-what-where), or adjacent allocator metadata.

## Mechanism

!!! note
    A heap buffer overflow writes past one allocation into the physically adjacent
    chunk. The escalation comes from *what* sits next door. Overwriting an adjacent
    application object's **length/size** field turns a bounded buffer into an
    out-of-bounds read or write; overwriting an adjacent object's **pointer** makes
    subsequent operations through that pointer an arbitrary read/write
    (write-what-where). Alternatively, corrupting allocator **metadata**
    (`size`/`prev_size`, `PREV_INUSE`) weaponises `free`/`malloc` (unlink- or
    freelist-style) into a controlled write. The boundary crossed is spatial memory
    safety: a contiguous write becomes a controlled primitive against a chosen victim.

## Walkthrough

Conceptual recipe (from public heap references):

1. Groom the heap so a controllable buffer sits immediately before a victim
   allocation — a length-bearing object, a pointer-bearing object, or a chunk header
   ([heap-grooming-feng-shui.md](heap-grooming-feng-shui.md)).
2. Trigger the overflow, overwriting the victim's length with a large value (or its
   data pointer with a target address).
3. For OOB read: use the inflated length to read adjacent memory and leak
   heap/libc pointers (defeating ASLR).
4. For arbitrary write: operate on the victim through its corrupted pointer, or
   reallocate over a corrupted-metadata chunk to obtain an overlapping allocation.
5. Aim the write at a high-value target (GOT, function pointer, `__free_hook`,
   a FILE vtable) for control-flow hijack.

!!! warning
    Adjacency is not guaranteed — it depends on allocator bin behaviour and grooming;
    metadata-corruption paths are version-specific.

## Detection

- AddressSanitizer / heap red-zones flag adjacent-chunk writes; fuzz under ASAN.
- Allocator integrity checks (glibc `malloc` "corrupted size vs. prev_size" aborts).
- Guard/quarantine pages and inter-object canaries.

## Mitigation

- Hardened allocators with metadata checksums, inline canaries, safe unlinking,
  out-of-line/encrypted metadata.
- Bounds validation of length/pointer fields; `_FORTIFY_SOURCE` for `memcpy`/`strcpy`.
- ASLR + non-executable heap; isolate untrusted data from sensitive objects.

## References

- [Heap Overflow — CTF Wiki](https://ctf-wiki.mahaloz.re/pwn/linux/glibc-heap/heapoverflow_basic/)
- [Heap Overflow — HackTricks](https://hacktricks.wiki/en/binary-exploitation/libc-heap/heap-overflow.html)
