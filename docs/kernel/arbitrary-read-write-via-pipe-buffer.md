# Arbitrary read/write via pipe_buffer

> Corrupt the `page` pointer of a `struct pipe_buffer` so ordinary pipe `read()`/`write()` operate on an arbitrary kernel physical page — a full-page arbitrary R/W primitive.

## Mechanism

!!! note
    A pipe holds an array of `struct pipe_buffer`, each referencing a `struct page *page`
    plus an `offset`/`len` window into it. Pipe `read()`/`write()` operate on
    `page[offset .. offset+len]`. If an attacker corrupts the `page` pointer (via UAF or an
    overflow into the pipe_buffer array), pipe I/O is redirected to an **arbitrary physical
    page** — kernel arbitrary read and write. Corrupting `ops` (→ `anon_pipe_buf_ops`)
    instead gives control-flow hijack; corrupting `flags`
    (`PIPE_BUF_FLAG_CAN_MERGE`) is the Dirty Pipe class.

The object (40 bytes):

```c
struct pipe_buffer {
    struct page *page;                      /* off 0   <-- corrupt for R/W */
    unsigned int offset;                    /* off 8  */
    unsigned int len;                       /* off 12 */
    const struct pipe_buf_operations *ops;  /* off 16  <-- corrupt for RIP */
    unsigned int flags;                     /* off 24 */
    unsigned long private;                  /* off 32 */
};
```

The default 16-buffer pipe array is `16 * 40 = 640` bytes → **kmalloc-1024**.

## Walkthrough

```c
int pfd[2];
pipe(pfd);
write(pfd[1], pagebuf, 0x1000);     /* populate a pipe_buffer.page */

/* ... UAF/overflow overwrites pipe_buffer.page with a target kernel page ... */

read(pfd[0], leak, 0x1000);         /* leaks a full page of kernel memory */
/* or write(pfd[1], data, n) to write the target page */
```

`anon_pipe_get_page()` pulls pages from `pipe_inode_info.tmp_page[2]`, and
`anon_pipe_put_page()` stores the (corrupted) pointer back for reuse — enabling write-back
to arbitrary kernel memory on subsequent pipe operations. Pointing `ops` at a fake
`anon_pipe_buf_ops` table supplies a function-pointer/control-flow target.

!!! warning
    Closing a corrupted pipe returns the attacked page to the page allocator, causing
    unpredictable kernel memory reuse — a cleanup landmine that can crash the kernel or
    leave a forensic signal. Restore the original `page` before close, or never close the
    pipe.

## Mitigation

No dedicated mitigation targets this primitive; defense relies on preventing the initial
`pipe_buffer` corruption (slab freelist hardening, freelist-pointer randomization, cache
isolation) and on the Dirty Pipe fix for the `flags`/uninitialized variant.

## References

- [Notes on the security properties of the pipe_buffer kernel object (Alexander Popov)](https://a13xp0p0v.github.io/2026/04/20/pipe-buffer-experiments.html)
