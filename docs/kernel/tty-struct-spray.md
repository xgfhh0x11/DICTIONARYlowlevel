# tty_struct spray

> Open `/dev/ptmx` many times to flood `kmalloc-1024` with `struct tty_struct` objects, reclaiming a freed 1024-cache slot — a reliable spray primitive whose `0x5401` magic and `ops` pointer make it a leak and corruption target.

## Mechanism

!!! note
    Opening `/dev/ptmx` invokes `ptmx_open()` → `tty_alloc_file()` + `tty_init_dev()`,
    allocating a `struct tty_struct` (~`0x2B8` bytes) into the **kmalloc-1024** slab (the
    companion `tty_file_private`, `0x20` bytes, lands in **kmalloc-32**). Repeatedly opening
    `/dev/ptmx` floods `kmalloc-1024` with `tty_struct` objects, reclaiming freed slabs of that
    size. The first field is `int magic` = **`TTY_MAGIC (0x5401)`**, a deterministic marker that
    confirms a reclaim/leak, and the `ops` pointer at `+0x18` is a reliable kernel-base leak
    source (it points at a known symbol such as `ptm_unix98_ops`).

## Walkthrough

```c
int ptmx_fd[N];
for (int i = 0; i < N; i++)
    ptmx_fd[i] = open("/dev/ptmx", O_RDWR | O_NOCTTY);  /* sprays tty_struct into kmalloc-1024 */
```

1. To reclaim a freed 1024-cache object: free the victim, then open `/dev/ptmx` to reallocate
   the freed slot with a `tty_struct`.
2. **Leak:** read the object and validate via `magic == 0x5401`; the adjacent `ops` pointer
   leaks the kernel base.
3. The sprayed object is then the substrate for the `ops`-overwrite RIP-control technique (kept
   separate) — any corruption must preserve `magic == 0x5401`, or `tty_paranoia_check()` makes
   `tty_ioctl()` return `-EINVAL` before reaching `ops`.

!!! warning
    `tty_struct` shares `kmalloc-1024` with many other objects, so it is most useful when the
    victim allocation is (or can be cross-cached into) that size class.

## Mitigation

- `CONFIG_SLAB_FREELIST_RANDOM` and freelist hardening reduce reclaim determinism.
- Dedicated/segregated caches and CFI (against the downstream `ops` call-through) blunt the
  follow-on exploitation.

## References

- [kernelpwn/technique/tty_struct.md (smallkirby)](https://github.com/smallkirby/kernelpwn/blob/master/technique/tty_struct.md)
- [Kernel Exploitation Pitfalls #1: tty_struct & msg_msg (Utkar5hM)](https://utkar5hm.github.io/posts/kernel-exploitation-pitfalls-1/)
