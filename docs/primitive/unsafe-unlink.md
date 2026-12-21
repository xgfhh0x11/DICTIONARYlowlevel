# unsafe unlink

> Forge a fake free chunk whose `fd`/`bk` point near a known global pointer so that, when `free()` consolidates and runs the `unlink()` macro, the safe-unlinking check passes and the macro overwrites that pointer with a near-arbitrary write.

## Mechanism

When glibc's `free()` merges a chunk with a free neighbour, it calls the `unlink()`
macro to splice the neighbour out of its doubly linked bin. Classic `unlink` (and a
naive understanding of the modern one) executes, for a chunk `P`:

```
FD = P->fd;
BK = P->bk;
FD->bk = BK;     // *(FD + offsetof(bk)) = BK
BK->fd = FD;     // *(BK + offsetof(fd)) = FD
```

Those two stores are writes through attacker-influenced `fd`/`bk` values. Modern glibc
guards them with the **safe-unlinking** check:

```
if (FD->bk != P || BK->fd != P)   malloc_printerr("corrupted double-linked list");
```

!!! note
    The invariant is "in a real doubly linked list `P->fd->bk == P` and
    `P->bk->fd == P`." The attack *satisfies* that check instead of breaking it. If
    there is a global pointer `chunk0_ptr` that holds the address of the chunk being
    attacked, set the fake chunk's `fd = &chunk0_ptr - 3*8` and `bk = &chunk0_ptr - 2*8`
    (8 = `sizeof(uint64_t)` on 64-bit). Then `FD->bk` and `BK->fd` both alias
    `chunk0_ptr` itself, which already equals `P` — so the check passes. The two
    macro stores then write `&chunk0_ptr - 0x18` into `chunk0_ptr` (and vice versa),
    leaving `chunk0_ptr` pointing **0x18 bytes before itself**. A subsequent write
    through `chunk0_ptr[...]` now reaches the pointer's own storage (and adjacent
    globals/GOT), upgrading the corruption into a near-arbitrary write.

## Walkthrough

The canonical reference is shellphish how2heap `unsafe_unlink.c`. The fake `fd`/`bk`
are crafted so the safe-unlinking check sees `chunk0_ptr` on both sides:

```c
// craft a fake free chunk in-place at chunk0_ptr so FD->bk == P and BK->fd == P
chunk0_ptr[2] = (uint64_t) &chunk0_ptr - (sizeof(uint64_t)*3);  // fake fd
chunk0_ptr[3] = (uint64_t) &chunk0_ptr - (sizeof(uint64_t)*2);  // fake bk

// make the next chunk's header point back to our fake chunk and clear PREV_INUSE
chunk1_hdr[0] = malloc_size;   // prev_size: distance to the fake chunk
chunk1_hdr[1] &= ~1;           // clear prev_inuse -> "previous chunk is free"

free(chunk1_ptr);              // backward consolidation runs unlink() on the fake chunk
```

After the `free()`, `chunk0_ptr` no longer points at the user data — it points at
`&chunk0_ptr - 0x18`. The exploit then writes through it to hit arbitrary memory:

```c
chunk0_ptr[3] = (uint64_t) victim_string;   // overwrite a pointer near chunk0_ptr
chunk0_ptr[0] = 0x4141414142424242LL;        // write through it -> arbitrary write
```

```
$ git clone https://github.com/shellphish/how2heap
$ cd how2heap/glibc_2.23 && make unsafe_unlink && ./unsafe_unlink
...
The new value of the global chunk0_ptr is &chunk0_ptr-0x18
We can now overwrite that pointer and write where we want
Now the next write to chunk0_ptr[...] modifies victim_string
```

!!! warning
    The technique requires a writable pointer to the chunk at a *known* address (the
    `chunk0_ptr` global) so the self-referential `fd`/`bk` can be computed — without
    it the safe-unlinking check cannot be satisfied. It also needs a heap overflow
    into the next chunk's `prev_size`/`size` header to clear `PREV_INUSE`. On modern
    glibc the additional `corrupted size vs. prev_size` check must also be respected,
    which is why how2heap stages `prev_size = malloc_size` to match. When there is no
    convenient pointer, related off-by-one / consolidation attacks
    (`off-by-null-poison-null-byte`, `house-of-einherjar`) are used instead.

## Detection

- glibc aborts with `malloc(): corrupted double-linked list` (the safe-unlinking
  check) or `corrupted size vs. prev_size` when the forged metadata is inconsistent.
- ASan flags the precursor `heap-buffer-overflow` into the next chunk header.
- Audit for a global/heap pointer to a chunk that an overflow can reach, combined with
  a `free()` of the adjacent chunk.

## Mitigation

- The safe-unlinking check itself (`FD->bk == P && BK->fd == P`, plus
  `corrupted size vs. prev_size`) is the in-allocator mitigation; keep glibc current.
- Eliminate the root heap overflow into chunk metadata (bounds-checked copies,
  `_FORTIFY_SOURCE`, ASan in testing).
- Avoid keeping long-lived globals that store the address of heap chunks where an
  overflow can forge `fd`/`bk` around them.

## References

- [how2heap: unsafe_unlink.c (shellphish, glibc_2.23)](https://github.com/shellphish/how2heap/blob/master/glibc_2.23/unsafe_unlink.c)
- [CTF-Wiki: Unlink](https://ctf-wiki.org/pwn/linux/user-mode/heap/ptmalloc2/unlink/)
