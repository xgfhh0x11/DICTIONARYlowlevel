# Pipe buffer grooming

> Linux pipes back their ring with a `kmalloc`'d `struct pipe_buffer` array whose size is attacker-selectable via `fcntl(F_SETPIPE_SZ)`, making pipes a precise, sprayable, reclaimable object for kernel heap feng shui.

## Mechanism

A pipe's data ring is an array of `struct pipe_buffer` allocated with `kmalloc()` (in `alloc_pipe_info()` / `pipe_resize_ring()`). Each element is small and well-structured:

```c
struct pipe_buffer {
    struct page *page;                       // physical page backing this slot
    unsigned int offset, len;                // window into the page
    const struct pipe_buf_operations *ops;   // function-pointer table
    unsigned int flags;
    unsigned long private;
};
```

!!! note
    The grooming power comes from three properties. **(1) Size control:** the number of `pipe_buffer` slots, and therefore the size of the backing `kmalloc` allocation, is chosen by the attacker with `fcntl(fd, F_SETPIPE_SZ, n)` (rounded by `round_pipe_size()` to a power-of-two page count). You pick which `kmalloc-N` cache the array lands in. **(2) Mass instantiation:** opening many pipes sprays many identically-sized allocations, and selectively `close()`-ing a subset punches predictable holes — classic feng shui to place a freed victim slot next to controllable allocations or to reclaim a freed object of the same cache size. **(3) Useful contents:** the `ops` and `page` fields are juicy corruption targets — overwriting `ops` redirects function pointers ([pipe_buf_operations hijack](pipe-buf-operations-hijack.md)); a controlled `page` pointer yields arbitrary read/write through ordinary `read()`/`write()`.

So pipes serve double duty: a *grooming* object (predictable kmalloc allocations you can spray/free at will) and a *target* object (one whose fields turn a heap overflow/UAF into R/W).

## Walkthrough

A representative grooming sequence (as in Alexander Popov's pipe_buffer experiments):

```c
#define N 1024
int p[N][2];
for (int i = 0; i < N; i++) {
    pipe(p[i]);
    // shrink right after creation so we don't hit the
    // /proc/sys/fs/pipe-user-pages-soft limit (default 16384 pages)
    fcntl(p[i][1], F_SETPIPE_SZ, 2 * PAGE_SIZE); // -> small kmalloc cache
    // write a unique tag so we can recognize this pipe's buffer later
    write(p[i][1], &i, sizeof(i));
}
```

Then open holes adjacent to a victim and let the vulnerable allocation reuse a freed slot:

```c
// free every other pipe's buffer array to create gaps in the slab
for (int i = 0; i < N; i += 2) close(p[i][0]), close(p[i][1]);
// trigger the bug here: the vulnerable kmalloc lands in one of the holes,
// overlapping a surviving pipe_buffer array.
```

??? example "Why F_SETPIPE_SZ matters for cache selection"
    Resizing changes which slab the array uses, e.g. a small 2-page pipe places
    the `pipe_buffer` array in a low `kmalloc` cache (`kmalloc-96`/`kmalloc-128`
    depending on slot count and kernel), while the default 64 KiB pipe lands the
    16-element array in `kmalloc-1k`. Matching the cache of your victim object is
    the whole game.

!!! warning
    Per-user pipe page accounting (`pipe-user-pages-soft`/`-hard`) caps how much you can spray; calling `F_SETPIPE_SZ` to shrink each pipe right after `pipe()` keeps you under the limit so large sprays remain possible.

## Detection

- Unusually large bursts of `pipe2()` + `fcntl(F_SETPIPE_SZ)` from one process are anomalous.
- KASAN/`CONFIG_SLAB_FREELIST_HARDENED` catch many of the corruptions grooming sets up.

## Mitigation

- `CONFIG_SLAB_FREELIST_RANDOM` and `CONFIG_SLAB_FREELIST_HARDENED` reduce adjacency predictability.
- Dedicated/segregated caches (e.g. `kmalloc-cg`, hardened usercopy) limit cross-object reuse that grooming depends on.

## References

- [Alexander Popov — Some notes on the security properties of the pipe_buffer kernel object](https://a13xp0p0v.github.io/2026/04/20/pipe-buffer-experiments.html)
- [xairy — Linux kernel exploitation resources](https://github.com/xairy/linux-kernel-exploitation)
