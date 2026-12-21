# smallbin corruption

> Corrupting the `fd`/`bk` pointers of a small bin's doubly-linked list so that glibc's unlink-on-allocation writes an attacker-chosen value.

## Mechanism

Small bins in glibc's ptmalloc hold same-size freed chunks (typically `< 0x400`)
in a **doubly-linked, FIFO list**. Each chunk stores a forward pointer `fd` and a
backward pointer `bk`. When `malloc()` services a request from a small bin, it
takes the last chunk (`victim = last(bin)`) and *unlinks* it by patching its
neighbours' pointers.

!!! note
    The invariant is the doubly-linked-list consistency: for the chunk being
    removed, `victim->bk->fd` must point back at `victim`. On the small-bin fast
    path glibc enforces exactly this — `bck = victim->bk; if (bck->fd != victim)
    malloc_printerr("malloc(): smallbin double linked list corrupted");` — then
    performs `bin->bk = bck; bck->fd = bin;`. That second store is an
    attacker-influenced write: if you control `victim->bk` (call it `bck`), the
    allocator writes the bin pointer (a libc address) into `bck->fd`, i.e. to
    `bck + offsetof(fd)`. The corruption thus turns a heap write into a
    *write of a libc pointer to an address of your choosing*, gated only by the
    `bck->fd == victim` check.

The classic doubly-linked-list `unlink` macro generalises this. Its guard is
`if (FD->bk != P || BK->fd != P) malloc_printerr("corrupted double-linked list");`
and the unlink body executes `FD->bk = BK; BK->fd = FD;` — two writes (to
`fd + offsetof(bk)` and `bk + offsetof(fd)`) that a crafted `fd`/`bk` redirect.

## Walkthrough

The "safe unlink" bypass crafts `fd`/`bk` to satisfy the consistency check using
a pointer `P` to the chunk pointer itself (e.g. a global holding the freed
chunk). On 64-bit, set:

```c
/* fake chunk fields, P = address of the pointer that holds this chunk */
fake->fd = (void *)((char *)&P - 0x18);   /* &P - 3*8  */
fake->bk = (void *)((char *)&P - 0x10);   /* &P - 2*8  */
```

These satisfy `FD->bk == P` and `BK->fd == P` because `*(&P - 0x18 + 0x18) == P`
and `*(&P - 0x10 + 0x10) == P`. When the chunk is unlinked, `FD->bk = BK` writes
`&P - 0x10` into `P` — so the global pointer now points slightly *before* the
real chunk, giving an overlapping write primitive into nearby data.

Modern PoCs (how2heap `unsafe_unlink.c`) use sizes outside the tcache range
(e.g. `0x420`) or pre-fill the matching tcache bin so the freed chunk lands in
the unsorted/small bin path instead of tcache.

??? example "Triggering the smallbin check under gdb (pwndbg)"
    ```text
    $ gdb -q ./vuln
    pwndbg> b *_int_malloc
    pwndbg> run
    # after corrupting victim->bk to a bad value, the next same-size malloc():
    malloc(): smallbin double linked list corrupted
    Program received signal SIGABRT, Aborted.
    pwndbg> bins
    smallbins
    0x90: 0x... -> 0xdeadbeef  (corrupted bk)   <-- fails bck->fd == victim
    ```
    The abort confirms the integrity check fired; a successful attack instead
    forges `bk` so `bck->fd == victim` holds and the write proceeds silently.

## Detection

glibc's own consistency checks abort the process with
`malloc(): smallbin double linked list corrupted` or `corrupted double-linked
list`. Hardened allocators, guard pages, and AddressSanitizer flag the
out-of-bounds write that corrupts the `fd`/`bk` metadata in the first place.

## Mitigation

The doubly-linked checks themselves are the primary mitigation and make naive
unlink unreliable. Note that **safe-linking does not protect these lists** — it
guards only the singly-linked tcache/fastbin `fd`. Prevent the precursor
out-of-bounds write (see [heap-buffer-overflow](heap-buffer-overflow.md) and
[off-by-one-error](off-by-one-error.md)), and compile with
[FORTIFY_SOURCE](../mitigation/fortify-source.md).

## References

- [CTF Wiki — unlink (ptmalloc2)](https://ctf-wiki.org/pwn/linux/user-mode/heap/ptmalloc2/unlink/)
- [HackTricks — Unlink Attack](https://hacktricks.wiki/en/binary-exploitation/libc-heap/unlink-attack.html)
- [shellphish/how2heap](https://github.com/shellphish/how2heap)
