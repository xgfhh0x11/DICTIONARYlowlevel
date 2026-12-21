# overlapping chunks

> Corrupting a freed chunk's size field so a later `malloc` returns a chunk that overlaps a still-live allocation, giving an attacker a second, aliasing view over another object.

## Mechanism

glibc's ptmalloc tracks each heap allocation as a *chunk*: a header holding the
`size` field (with the low bits `PREV_INUSE`, `IS_MMAPPED`, `NON_MAIN_ARENA`)
followed by user data. The allocator finds the next chunk purely by arithmetic —
`next = (char*)chunk + (chunk->size & ~0x7)`. There is no separate record of
where one allocation ends and the next begins; the `size` field *is* the boundary.

!!! note
    The invariant is that a chunk's `size` field accurately describes its extent,
    so consecutive chunks tile memory without gaps or overlaps. When a freed chunk
    sits in the unsorted bin and its `size` is enlarged, the allocator believes
    that one bin chunk spans a region that, in reality, also contains a *separate,
    still-allocated* chunk. Servicing a request of the inflated size hands the
    caller a pointer whose range overlaps the live chunk. The two pointers now
    alias the same bytes: a write through one is visible through the other. This
    converts a single heap-metadata corruption into an arbitrary read/write over
    whatever object you arranged to place inside the overlapped region — function
    pointers, length fields, or other allocator metadata.

The overlap is powerful because it sidesteps allocator integrity checks aimed at
*free-list* corruption: nothing is unlinked incorrectly. The lie is purely in the
size, and once the inflated chunk is re-allocated the alias persists for the
object's whole lifetime.

## Walkthrough

shellphish's how2heap `overlapping_chunks.c` (glibc_2.31) is the canonical demo.
It allocates three chunks, frees the middle one into the unsorted bin, then
overwrites that freed chunk's size to swallow the chunk after it:

```c
p1 = malloc(0x78);    /* 0x80 chunk */
p2 = malloc(0x4f8);   /* 0x500 chunk -- the one we will inflate */
p3 = malloc(0x78);    /* 0x80 chunk -- the victim we want to overlap */

free(p2);             /* p2 goes to the unsorted bin */

/* the overflow / arbitrary write: enlarge p2's size to cover p3 */
int evil_chunk_size = 0x581;
*(p2 - 1) = evil_chunk_size;   /* p2-1 is the size field (size_t units) */

/* re-allocate the now-oversized region */
p4 = malloc(0x508);            /* served from the inflated unsorted-bin chunk */
/* p4 now overlaps p3: writes through p4 land in p3's user data */
```

After the re-allocation, `p4` spans both the old `p2` region *and* `p3`. Writing
through `p4` changes the bytes the program still reads through `p3`, and vice
versa — the demo asserts exactly this aliasing to prove the overlap.

??? example "Expected behaviour of overlapping_chunks.c"
    ```text
    The CHUNK_SIZE of p2 is changed to allow for overlapping
    Now we malloc a new chunk p4 ...
    p4 is inside the chunk we allocated as p3

    Writing 0x42... through p4 ...
    p3 now reads:  BBBBBBBB...        <- p3 sees data we wrote via p4
    Writing 0x43... through p3 ...
    p4 now reads:  ...CCCCCCCC        <- p4 sees data we wrote via p3
    ```
    The two pointers report each other's writes, confirming a single block of
    memory is reachable through two independent allocations.

!!! warning
    The chosen `evil_chunk_size` (here `0x581`) must keep the `PREV_INUSE` bit set
    and stay aligned, otherwise `free`/`malloc` consistency checks abort. Modern
    glibc also enforces that an unsorted-bin chunk's *next* chunk has `PREV_INUSE`
    unset where applicable — the how2heap source notes a patch tightening this —
    so the exact sizes and bin path matter per glibc version.

## Detection

The precursor is an out-of-bounds write into chunk metadata, which ASan and
guard-page allocators catch at the moment of corruption. After the fact, glibc's
own `malloc(): ...` integrity messages or a crash inside `malloc`/`free` on a
mangled chunk indicate metadata tampering.

## Mitigation

Prevent the heap overflow / arbitrary write that rewrites the size field (see
[heap-buffer-overflow](heap-buffer-overflow.md) and
[arbitrary-write-primitive](arbitrary-write-primitive.md)). Hardened allocators,
heap canaries between chunks, and `_FORTIFY_SOURCE` raise the bar; ASan in test
builds catches the overlap-enabling write directly.

## References

- [shellphish/how2heap — glibc_2.31/overlapping_chunks.c](https://github.com/shellphish/how2heap/blob/master/glibc_2.31/overlapping_chunks.c)
- [shellphish/how2heap — README](https://github.com/shellphish/how2heap/blob/master/README.md)
