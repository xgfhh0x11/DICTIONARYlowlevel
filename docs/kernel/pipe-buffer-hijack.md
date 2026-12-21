# pipe_buffer hijack

> Corrupt the `page` pointer of a `struct pipe_buffer` so that ordinary pipe `read()`/`write()` operate on an attacker-chosen `struct page` — a data-only, full-page kernel read/write primitive.

## Mechanism

!!! note
    A pipe is backed by a ring of `struct pipe_buffer` entries, each of which references a
    `struct page *page` plus an `offset`/`len` window into that page. Pipe I/O is *defined*
    in terms of that pointer: `write()` copies user bytes into `page[offset..]` and `read()`
    copies them back out. The kernel never re-validates that `page` points at a page it
    actually allocated for the pipe. So if an attacker can corrupt the `page` field — via a
    slab out-of-bounds write into the buffer array, or a use-after-free that re-allocates the
    array under attacker control — subsequent pipe I/O is redirected to *any* `struct page`,
    i.e. any physical page in the system. No function pointer is hijacked and no code is
    executed in an unexpected place; this is a pure **data-only** primitive, which is why it
    survives CFI/SMEP/SMAP.

The 40-byte object on a 64-bit kernel:

```c
struct pipe_buffer {
    struct page *page;                      /* off 0x00  <-- corrupt for page R/W */
    unsigned int offset;                    /* off 0x08 */
    unsigned int len;                       /* off 0x0c */
    const struct pipe_buf_operations *ops;  /* off 0x10  (anon_pipe_buf_ops) */
    unsigned int flags;                     /* off 0x18 */
    unsigned long private;                  /* off 0x20 */
};
```

A default pipe has 16 buffers: `16 * 40 = 640` bytes → the array lands in **kmalloc-1k**.
`fcntl(fd, F_SETPIPE_SZ, n*PAGE_SIZE)` rounds the ring size up to a power of two, which moves
the array into a different cache and is a standard way to land it in a chosen kmalloc bucket
for cross-cache grooming.

## Walkthrough

A pipe write first allocates a fresh page and stores it in the active buffer:

```c
/* simplified anon_pipe write path */
struct page *page = alloc_page(GFP_HIGHUSER | __GFP_ACCOUNT);
buf        = &pipe->bufs[head & mask];
buf->page  = page;
buf->ops   = &anon_pipe_buf_ops;
buf->offset = 0;
buf->len    = 0;
copied = copy_page_from_iter(page, 0, PAGE_SIZE, from);
```

After corrupting `page` (and setting `offset`/`len` to span the region you want), the same
pipe FD becomes an arbitrary-page window:

```c
int pfd[2];
pipe(pfd);
write(pfd[1], scratch, 0x10);        /* materialise a pipe_buffer with a real page  */

/* ... OOB write / UAF replaces pbuf->page with the target struct page ... */
pbuf->page   = target_struct_page;   /* any page in the system                      */
pbuf->offset = off_within_page;      /* byte window start                           */
pbuf->len    = nbytes;               /* bytes available to read()                   */

read(pfd[0], leak, nbytes);          /* leaks the target physical page              */
write(pfd[1], data, nbytes);         /* writes the target physical page             */
```

To aim at a *heap* object you must convert its virtual address to the address of its
`struct page` in the `vmemmap` array (each `struct page` is 0x40 bytes):

??? example "virt → struct page (vmemmap) arithmetic"
    ```c
    /* page index = phys >> 12 ; struct page = vmemmap_base + index * sizeof(struct page) */
    page = vmemmap_base
         + (((target_virt & 0xffffffff) >> 12) * 0x40)
         + ((0x100000000ULL >> 12) * 0x40);
    ```
    The 0x40 scale factor is `sizeof(struct page)`; the `>> 12` converts a (physmap-relative)
    address into a page-frame number. Targeting kernel *code* pages instead requires
    brute-forcing the randomized physical load base in multiples of `CONFIG_PHYSICAL_ALIGN`.

!!! warning
    Closing a pipe whose `page` you redirected returns the *target* page to the buddy
    allocator (`anon_pipe_buf_release` drops a ref on whatever `page` points at), corrupting
    unrelated kernel memory. Restore the original `page` before `close()`, or simply never
    close the pipe.

## Detection

The redirected page can be a `struct page` for memory the pipe never owned; refcount
underflow / `bad page state` oops on cleanup, or `page_owner` / `CONFIG_DEBUG_VM` tracking,
can surface the abuse. Unexpectedly large or repeated `F_SETPIPE_SZ` requests preceding heap
grooming are a behavioral signal.

## Mitigation

There is no dedicated mitigation for the primitive itself — defense is to prevent the initial
`pipe_buffer` corruption: slab freelist hardening (`CONFIG_SLAB_FREELIST_HARDENED` /
`RANDOM`), cache isolation, and cross-cache-resistant allocators. Hardened allocators that
detect cross-cache reuse (see [cross-cache-attack](cross-cache-attack.md)) raise the bar for
landing the OOB/UAF that seeds the overwrite.

## References

- [Some notes on the security properties of the pipe_buffer kernel object (Alexander Popov)](https://a13xp0p0v.github.io/2026/04/20/pipe-buffer-experiments.html)
- [pipe_buffer arbitrary read write (Interrupt Labs)](https://www.interruptlabs.co.uk/articles/pipe-buffer)
