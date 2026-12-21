# pipe_buf_operations hijack

> Overwriting a `pipe_buffer`'s `ops` pointer (the `const struct pipe_buf_operations *`) points the kernel at a forged operations table; when the pipe buffer is confirmed, stolen, or released, the kernel calls a function pointer the attacker controls — a control-flow hijack out of a pipe corruption.

## Mechanism

!!! note
    Every `struct pipe_buffer` carries a pointer to its operations vtable:

    ```c
    struct pipe_buffer {
        struct page *page;                       /* the backing page          */
        unsigned int offset, len;
        const struct pipe_buf_operations *ops;   /* <-- hijack target         */
        unsigned int flags;
        unsigned long private;
    };

    struct pipe_buf_operations {
        int  (*confirm)(struct pipe_inode_info *, struct pipe_buffer *);
        void (*release)(struct pipe_inode_info *, struct pipe_buffer *);
        bool (*try_steal)(struct pipe_inode_info *, struct pipe_buffer *);
        bool (*get)(struct pipe_inode_info *, struct pipe_buffer *);
    };
    ```

    For an anonymous pipe, `ops` normally points at the read-only kernel global
    `anon_pipe_buf_ops`. The invariant the attack breaks: the kernel *trusts* `ops`
    and calls through it without re-validating that it still points into kernel rodata.
    If a bug overwrites `ops` to point at attacker-controlled memory holding a fake
    `pipe_buf_operations`, then the next operation on that buffer dereferences a forged
    function pointer. `->release(pipe, buf)` is the most-used trigger because it fires
    whenever a consumed buffer is torn down — e.g. when the pipe is drained or closed —
    so the attacker controls *when* the call happens.

This requires a write into the `pipe_buffer` array (allocated from a kmalloc cache —
e.g. `kmalloc-1k` for a default 64 KB pipe of 16 buffers, or `kmalloc-192` if the pipe
is resized so the array is smaller). It is reachable via slab OOB, UAF, or a
[page-uaf](page-uaf.md)/[page-spray](page-spray.md) reclaim that lands attacker data over
a `pipe_buffer`. Note the *data-only* cousin: overwriting `page`/`offset`/`len` instead
of `ops` yields arbitrary read/write without touching a code pointer — see
[arbitrary-read-write-via-pipe-buffer](arbitrary-read-write-via-pipe-buffer.md) and
[pipe-buffer-hijack](pipe-buffer-hijack.md).

## Walkthrough

```c
/* 1. Open a pipe and write so at least one pipe_buffer has ops = &anon_pipe_buf_ops. */
int p[2]; pipe(p);
write(p[1], "A", 1);

/* 2. Via the memory-corruption primitive, overwrite the target pipe_buffer:
 *      buf->ops = <addr of a fake pipe_buf_operations under attacker control>;
 *    The fake table's ->release (offset 8) holds the hijack target (e.g. a
 *    stack-pivot / ROP entry, or with CFI a permitted call target). */
corrupt_pipe_buffer_ops(target, fake_ops);

/* 3. Trigger the call: draining/closing the pipe invokes ops->release(pipe, buf). */
close(p[0]);            /* consumes buffers -> pipe_buf_release -> ops->release() */
close(p[1]);
```

Inside the kernel, the dispatch helpers call straight through `ops`:

```c
/* fs/pipe.c (paraphrased) */
static inline void pipe_buf_release(struct pipe_inode_info *pipe,
                                    struct pipe_buffer *buf)
{
    const struct pipe_buf_operations *ops = buf->ops;
    buf->ops = NULL;
    ops->release(pipe, buf);     /* forged pointer is called here */
}
```

??? example "Why `->release` is the favoured slot"
    `confirm` runs early on read and may not fire if the buffer is already consumed;
    `try_steal`/`get` depend on splice/tee paths. `release` is guaranteed to run for
    any populated buffer at pipe teardown, and teardown is attacker-initiated via
    `close()`, giving a reliable, well-timed call of a fully attacker-chosen pointer.

!!! warning
    On a kernel with fine-grained Control-Flow Integrity (kCFI/CFI), an indirect call
    through `ops->release` is type-checked, so a raw ROP entry will fault. This pushes
    real-world pipe exploitation toward the *data-only* `pipe_buffer->page` rewrite
    (arbitrary R/W, no code pointer) rather than `ops` hijack. The Dirty Pipe bug is a
    related-but-distinct `pipe_buffer.flags` issue, not an `ops` overwrite — see
    [dirty-pipe-page-cache-write](dirty-pipe-page-cache-write.md).

## Mitigation

`CONFIG_CFI_CLANG` (kCFI) type-checks the indirect `ops->release` call, blocking
arbitrary targets. Allocating the page-pointed data and the `pipe_buffer` array from
hardened/separated caches, and `struct page`-ownership checks, reduce the corruption
surface. Read-only `anon_pipe_buf_ops` in rodata means the legitimate table cannot be
patched — only the *pointer* to it can — so protecting the `pipe_buffer` allocation is
the real defense.

## References

- [pipe_fs_i.h — struct pipe_buf_operations / pipe_buffer (Linux v6.6)](https://elixir.bootlin.com/linux/v6.6/source/include/linux/pipe_fs_i.h)
- [Some notes on the security properties of the pipe_buffer kernel object (Alexander Popov)](https://a13xp0p0v.github.io/2026/04/20/pipe-buffer-experiments.html)
- [pipe_buffer arbitrary read write (Interrupt Labs)](https://www.interruptlabs.co.uk/articles/pipe-buffer)
