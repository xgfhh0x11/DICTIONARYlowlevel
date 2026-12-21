# pipe_buffer ops overwrite data-only attack

> Repoint a freed/re-sprayed `pipe_buffer`'s `ops` pointer at a *forged* `pipe_buf_operations` table (or chain a page UAF) so pipe teardown drives attacker-chosen behavior — without overwriting any kernel `.text`.

## Mechanism

!!! note
    Every `pipe_buffer` carries `ops`, a pointer to a `struct pipe_buf_operations` vtable
    (`anon_pipe_buf_ops`) whose `release`/`try_steal`/`get` callbacks the pipe code invokes
    during normal lifecycle events (e.g. `release` runs when a consumed buffer is recycled or
    the pipe is closed). The kernel trusts `ops` blindly. Overwriting it via a `pipe_buffer`
    UAF — free the buffer array, re-allocate the same slab slot with controlled bytes — lets
    the attacker point `ops` at a *fake* table whose function pointers they fill in. This is
    "data-only" in the sense that no kernel code is patched and no read-only vtable is
    modified: the attacker forges a writable replica table in controlled memory and the
    kernel dereferences it as if it were genuine. A closely related, fully data-only variant
    avoids `ops` entirely: partially overwrite the **`page`** pointer so one pipe's buffer
    aliases another pipe's live page (the *PageJack* page-UAF), giving page-granular R/W with
    no forged pointers at all.

```c
struct pipe_buf_operations {
    int  (*confirm)(struct pipe_inode_info *, struct pipe_buffer *);
    void (*release)(struct pipe_inode_info *, struct pipe_buffer *); /* invoked on recycle/close */
    bool (*try_steal)(struct pipe_inode_info *, struct pipe_buffer *);
    bool (*get)(struct pipe_inode_info *, struct pipe_buffer *);
};
```

The buffer array is **kmalloc-1k** for a default 16-buffer pipe (`16 * 40 = 640` bytes);
`fcntl(fd, F_SETPIPE_SZ, …)` relocates it to another cache for grooming. Because the array is
a plain kmalloc allocation, a UAF or cross-cache reclaim can replace its contents wholesale.

## Walkthrough

The UAF flow: get a `pipe_buffer` array freed, then spray a controlled object of the same
size into the slot so that the bytes interpreted as `pipe_buffer[i].ops` point at attacker
memory; triggering a buffer recycle / `close()` calls `ops->release`:

```c
int pfd[2];
pipe(pfd);
write(pfd[1], buf, 0x10);            /* live pipe_buffer with real page + ops */

/* ... free the pipe_buffer array (UAF) and re-spray the slot ... */
/* attacker bytes now overlay the buffer:                          */
fake[i].ops = &forged_ops;           /* forged_ops.release = controlled */

close(pfd[0]); close(pfd[1]);        /* pipe teardown calls ops->release */
```

The pure page-UAF (PageJack) alternative needs no forged table — a *partial* overwrite of
`page` is enough to make two pipes share a page:

```c
/* OOB write touches only the low bytes of pbuf->page, aliasing it
   onto a page that another, still-open pipe owns -> page use-after-free */
pbuf->page = (struct page *)((uintptr_t)pbuf->page & ~0xffffUL | groomed_low);
```

??? example "Why this stays "data-only""
    On platforms with kernel CFI or where `ops` is consumed only as data (e.g. derived
    primitives that read `ops` to leak the kernel base via the static `anon_pipe_buf_ops`
    symbol address — see [kernel-base-leak-via-ops-pointer](kernel-base-leak-via-ops-pointer.md)),
    the attacker never needs an executable target. The PageJack variant in particular touches
    only a data pointer and a page, so it is unaffected by SMEP/SMAP/CFI; mitigation must come
    from preventing the heap corruption itself.

!!! warning
    A forged `ops` table that does not faithfully implement `release`/`get` refcounting will
    desynchronize the page allocator and crash on the *next* unrelated allocation, not at the
    moment of corruption — making these bugs deceptively unstable. Returning the original
    `page`/`ops` before teardown is the reliable cleanup path.

## Mitigation

No primitive-specific mitigation exists; defense is preventing the `pipe_buffer` UAF/OOB:
freelist hardening, cross-cache-aware allocators, and slab cache isolation. The static
location of `anon_pipe_buf_ops` (a KASLR-leak oracle) is unrelated to the corruption and not
itself a fixable surface.

## References

- [Some notes on the security properties of the pipe_buffer kernel object (Alexander Popov)](https://a13xp0p0v.github.io/2026/04/20/pipe-buffer-experiments.html)
- [pipe_buffer arbitrary read write (Interrupt Labs)](https://www.interruptlabs.co.uk/articles/pipe-buffer)
