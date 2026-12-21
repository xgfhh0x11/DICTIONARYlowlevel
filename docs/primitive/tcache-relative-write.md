# tcache relative write

> A partial (low-byte) overwrite of a tcache chunk's `next` pointer that redirects the next allocation to a nearby heap object without a full address leak.

## Mechanism

!!! note "Invariant abused: only the low bytes of `next` need to change to point within the same heap page"
    Standard `tcache-poisoning` overwrites the whole `next` (fd) word of a
    queued `tcache_entry`:

    ```c
    typedef struct tcache_entry { struct tcache_entry *next; uintptr_t key; } tcache_entry;
    ```

    `tcache_get` promotes `e->next` to the list head with no bounds check, so
    the next `malloc` returns whatever `next` names. The **relative** variant
    only rewrites the **low 1–2 bytes** of `next`. Because heap allocations
    share the upper bits of their address (same arena page / `mmap` region),
    flipping the low byte moves the returned pointer to a *different chunk a few
    slots away* — overlapping an adjacent in-use object — using only a
    single-byte overflow (e.g. an off-by-one or null-byte overflow). No heap
    leak is needed for the high bits, only knowledge of the relative offset,
    which makes this a primary heap-ASLR bypass for tcache.

    On glibc ≥ 2.32, `next` is mangled by
    `PROTECT_PTR(pos, ptr) = ((pos >> 12) ^ ptr)`. The XOR key
    (`pos >> 12`) is constant within a page, so the **low 12 bits survive
    mangling unchanged**: the least-significant byte can still be edited
    directly, keeping the relative-write trick alive under safe-linking.

## Walkthrough

Builds on `tcache-poisoning`; here the write is partial.

```c
char *a = malloc(0x40);   // ... a, b, c laid out adjacently on the heap
char *b = malloc(0x40);
char *t = malloc(0x40);   // the object we want a second handle to
free(b);                  // tcache[0x40]: [ b ]  (b->next = mangled 0)

// VULNERABILITY: 1-byte relative overwrite of b->next's LSB
// shift the head from b to point at t's user data within the same page
*(unsigned char *)b = (unsigned char)((size_t)t & 0xff);   // low byte only

malloc(0x40);             // returns b
char *dup = malloc(0x40); // returns ~t  -> overlapping handle to t
```

**Expected output:** the second allocation lands inside (or one slot from)
`t`, giving an overlapping pointer that aliases a live object — typically used
to corrupt an adjacent struct's size/pointer fields without ever leaking a
full heap address.

!!! warning "Alignment and the low nibble"
    The forged low byte must keep 16-byte alignment (`& 0xf == 0`) or
    `tcache_get` aborts with `malloc(): unaligned tcache chunk detected`.
    Pick a target whose low nibble is already 0. A single byte only reaches
    targets within the same 256-byte window; for larger jumps overwrite two
    bytes (and beware crossing a page boundary, where `pos >> 12` differs).

## Mitigation

- The `aligned_OK` check in `tcache_get` forces the forged LSB to stay
  16-byte aligned.
- Safe-Linking does not stop a low-byte edit (the key is page-constant), so the
  relative write survives; full hardening requires heap layout randomization at
  finer than page granularity, which glibc does not provide.

## References

- [how2heap — tcache_poisoning.c (glibc 2.35)](https://github.com/shellphish/how2heap/blob/master/glibc_2.35/tcache_poisoning.c)
- [glibc 2.35 malloc.c — PROTECT_PTR / tcache_get](https://github.com/bminor/glibc/blob/glibc-2.35/malloc/malloc.c)
- [CTF-Wiki — tcache attack](https://ctf-wiki.org/pwn/linux/user-mode/heap/ptmalloc2/tcache-attack/)
