# Null-byte overflow

> A single-byte (often NUL) off-by-one write into an adjacent object's size/length metadata corrupts the allocator's view of chunk boundaries, producing overlapping allocations and an arbitrary read/write primitive.

## Mechanism

!!! note
    Allocators trust the **size/length field that immediately follows a buffer**. A loop that
    writes `buf[len]` instead of stopping at `buf[len-1]`, or a string routine that appends a
    terminating `'\0'` one byte past the end, overwrites the first byte of the *next* object's
    metadata. Because little-endian size fields keep their most significant bytes in higher
    addresses, clobbering the **lowest byte** with `0x00` only *shrinks* a size (e.g.
    `0x511 -> 0x500`) — a small, "plausible" corruption the allocator does not reject. The
    allocator then disagrees with reality about where one chunk ends and the next begins.

The breaking invariant: a chunk's recorded size must match the gap to the next chunk's header.
A poisoned null byte silently violates this, so a later free/coalesce merges memory that is
still in use, yielding **overlapping chunks**.

## Walkthrough

The classic userland illustration is shellphish's how2heap `poison_null_byte` (glibc). The
shape, stripped to essentials:

1. Allocate adjacent chunks `prev`, `victim`, and a barrier chunk so nothing consolidates yet.
2. Free/relink to set up the unsorted/large bins so a forged "previous chunk" is reachable.
3. Shrink `prev`'s size by `0x10` and set the next header's `prev_size` to bridge the gap:

```c
/* off-by-one NUL lands on victim's size LSB: 0x511 -> 0x500 */
((char *)victim)[-8] = '\x00';
```

4. Freeing `victim` triggers **backward consolidation** against the forged previous chunk. The
   unlink check passes because `fd`/`bk` were groomed, so glibc merges a large region into the
   unsorted bin.
5. Two subsequent `malloc`s now hand back **overlapping** pointers — writing through one edits
   the other's contents (and, by extension, any sensitive pointer that lands there).

??? example "how2heap expected outcome"
    ```
    The new chunk and the victim chunk now overlap.
    We can edit the contents of the victim chunk via the new chunk:
    new chunk data: AAAAAAAA   victim chunk data: AAAAAAAA
    ```

In the kernel the same primitive applies to slab objects: a one-byte overflow off the end of a
`kmalloc-N` object lands on the first bytes of the neighboring object. If that neighbor begins
with a length/count field (common for elastic objects, `msg_msg`, etc.), shrinking or zeroing
it desynchronizes later reads/writes, giving overlapping or oversized access into adjacent
victim objects after suitable heap grooming.

!!! warning
    Modern glibc (>= 2.29) added `chunksize(p) != prev_size (next_chunk)` and unlink integrity
    checks, so naive poison-null-byte fails; working versions pre-stage bin pointers to satisfy
    them (see the per-glibc how2heap variants). In the kernel, hardened freelist checks and
    `CONFIG_SLAB_FREELIST_HARDENED` similarly constrain which adjacent field is safe to corrupt.

## Detection

ASan/KASAN flag the one-byte OOB write directly. Allocator integrity assertions
(`malloc(): corrupted ...`, slab redzone/poison mismatches) fire on the desync at the next
free.

## Mitigation

- Bounds-correct the loop/copy (off-by-one is the root cause); use length-aware string APIs.
- Heap hardening: glibc unlink/size checks, `CONFIG_SLAB_FREELIST_HARDENED`, redzones, and
  randomized freelists (see [freelist poisoning](freelist-poisoning.md)) all raise the cost.

## References

- [how2heap poison_null_byte (glibc 2.31)](https://github.com/shellphish/how2heap/blob/master/glibc_2.31/poison_null_byte.c)
- [how2heap poison_null_byte (glibc 2.35)](https://github.com/shellphish/how2heap/blob/master/glibc_2.35/poison_null_byte.c)
- [Heap Exploitation: Off-By-One / Poison Null Byte (devel0pment.de)](https://devel0pment.de/?p=688)
