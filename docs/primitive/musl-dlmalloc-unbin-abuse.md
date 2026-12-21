# musl dlmalloc Unbin Abuse

> Corrupt a free chunk's `prev`/`next` so pre-1.2.1 musl's unchecked `unbin()` performs an attacker-controlled write.

## Mechanism

!!! note "The invariant being broken"
    musl **before 1.2.1** used a dlmalloc-derived allocator: free chunks lived in 64
    doubly-linked circular bins selected via a `binmap` bitmap. Removing a chunk from a
    bin is done by `unbin()`, a classic unsafe doubly-linked-list unlink with **no**
    `fd/bk` consistency check (unlike glibc's `P->fd->bk == P`).

```c
static void unbin(struct chunk *c, int i)
{
    if (c->prev == c->next)
        a_and_64(&mal.binmap, ~(1ULL<<i));
    c->prev->next = c->next;   // write c->next near c->prev
    c->next->prev = c->prev;   // write c->prev near c->next
    c->csize |= C_INUSE;
    NEXT_CHUNK(c)->psize |= C_INUSE;
}
```

## Walkthrough

High-level, from the musl source and the Safe-Linking analysis:

1. Corrupt an in-bin free chunk's `prev`/`next` (heap overflow into an adjacent free
   chunk, or forge a fake free chunk and have the allocator bin/unbin it).
2. When `unbin()` runs, `c->prev->next = c->next` and `c->next->prev = c->prev` become
   a write primitive: with `prev = target - offsetof(next)` and `next = value`, `value`
   is written near `target` (plus a reciprocal write near `value`).
3. Both pointers must be writable (each is dereferenced and written), so it is aimed at
   a writable pointer table / function-pointer-adjacent structure. musl lacks
   `__malloc_hook`/`__free_hook`, so the write targets application pointers rather than
   allocator hooks.

## Detection

- Heap-consistency canaries between chunks; runtime checks that an unbinned chunk
  satisfies `c->prev->next == c && c->next->prev == c`.
- AddressSanitizer / hardened-malloc shims in CI; fuzzing allocator paths with bin
  churn; monitoring for writes landing in pointer tables shortly after `free()`.

## Mitigation

- Upgrade off pre-1.2.1 musl (this allocator class is gone in mallocng).
- Where stuck: safe-unlink consistency checks and pointer obfuscation (Safe-Linking
  style XOR of `fd/bk` with a per-heap secret).
- Compile with overflow detection; isolate metadata from user data.

## References

- [musl v1.1.24 source — unbin() in src/malloc/malloc.c](https://git.musl-libc.org/cgit/musl/tree/src/malloc/malloc.c?h=v1.1.24)
- [Safe-Linking — Eliminating a 20 year-old malloc() exploit primitive (Check Point Research)](https://research.checkpoint.com/2020/safe-linking-eliminating-a-20-year-old-malloc-exploit-primitive/)
