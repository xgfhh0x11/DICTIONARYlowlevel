# io_uring UAF (CVE-2021-41073)

> A missing buffer-select check in loop_rw_iter() advances a kernel io_buffer pointer as if it were a userspace address, so io_put_kbuf() later frees an attacker-chosen offset in kmalloc-32 — a controllable free that becomes a use-after-free LPE.

## Mechanism

!!! note
    io_uring lets a request *select* its data buffer from a pre-registered pool via the `IOSQE_BUFFER_SELECT` SQE flag. When selected, the kernel stores a pointer to a `struct io_buffer` (a 32-byte object in `kmalloc-32`) in `req->rw.addr`, and sets `REQ_F_BUFFER_SELECT`. The invariant the code *should* maintain: a `req->rw.addr` flagged `BUFFER_SELECT` is a **kernel** pointer and must never be advanced as if it were a userspace iov address. The bug is that `loop_rw_iter()` — the fallback read/write loop used for files lacking `read_iter`/`write_iter` (e.g. many `/proc` files) — does `req->rw.addr += nr;` after each transfer **without checking the flag**, advancing the kernel `io_buffer` pointer by the number of bytes moved.

After the loop, completion runs `io_put_rw_kbuf()` → `io_put_kbuf()`, which `kfree()`s `kbuf` derived from the now-advanced `req->rw.addr`. Because the attacker controls `nr` (the transfer size) they control the **offset** added, so they free a pointer at a chosen displacement from the original `io_buffer`:

> "effectively gain the ability to free buffers in the `kmalloc-32` cache at a controllable offset from our originally allocated buffer."

That is a controlled free of live kernel memory. If the freed slot still has a live reference elsewhere, it becomes a use-after-free / type confusion in `kmalloc-32`. The vulnerable code is in `fs/io_uring.c`, affecting Linux 5.10 through 5.14.6.

The object involved:

```c
struct io_buffer {
    struct list_head list;   /* offset 0 — first member; leaks heap pointers */
    __u64 addr;
    __u32 len;
    __u16 bid;
};                           /* exactly 32 bytes -> kmalloc-32 */
```

`io_buffer`s are created with `IORING_OP_PROVIDE_BUFFERS`, which doubles as the heap-grooming primitive.

## Walkthrough

End-to-end, following the chompie exploit:

1. **Groom.** Spray ~1000 `io_buffer`s via `io_uring_prep_provide_buffers()` to drain `kmalloc-32` and obtain predictable adjacency / fresh slab pages.
2. **Co-locate.** Free and reclaim must hit the same SLUB per-CPU slab, so set up the ring with `IORING_SETUP_SQPOLL`, pin workers with `IORING_REGISTER_IOWQ_AFF`, and pin exploit threads with `sched_setaffinity()` (see ./io-uring-sqpoll-technique.md).
3. **Trigger the controlled free.** Submit a read on a `loop_rw_iter` file (e.g. a `/proc` file) with `IOSQE_BUFFER_SELECT`; the post-loop `req->rw.addr += nr` shifts the pointer, and completion `kfree()`s a chosen `kmalloc-32` slot.

```c
struct io_uring_sqe *sqe = io_uring_get_sqe(&ring);
io_uring_prep_read(sqe, proc_fd, NULL, len, 0);
sqe->flags |= IOSQE_BUFFER_SELECT;   /* req->rw.addr becomes a kernel io_buffer ptr */
sqe->buf_group = GID;
io_uring_submit(&ring);              /* loop_rw_iter advances the kernel ptr, then kfrees it */
```

4. **Reclaim (universal heap spray).** Re-allocate the freed 32-byte slot with attacker-controlled content using `setxattr()` whose `copy_from_user` is stalled by a **FUSE** read (a replacement for `userfaultfd` when `vm.unprivileged_userfaultfd=0`). The blocked `setxattr` keeps a controlled 32-byte object alive indefinitely on the freed slot.

5. **Leak (universal heap leak).** Block `setxattr`, trigger the UAF free, allocate a *target* object onto the slot, unblock, and read it back via `getxattr()`. Useful overlay targets:
   - `io_tctx_node` — per-thread io_uring node whose `task` field points at the process `task_struct`.
   - `io_buffer.list` (offset 0) — leaks relative heap position to compute sprayed-object addresses.
   - `seq_operations` (open `/proc/cmdline`) — leaking its `single_next()` function pointer defeats KASLR.

6. **Code execution.** Overlay/forge an `sk_filter` whose `prog` points at a fake `bpf_prog`; the fake `bpf_func` / `insns` run an interpreter or ROP payload to overwrite `cred->uid`/`cred->euid` → root.

??? example "Reading slab geometry to size the spray"
    ```sh
    $ cat /sys/kernel/slab/kmalloc-32/objs_per_slab
    128
    $ cat /sys/kernel/slab/kmalloc-32/cpu_partial
    30
    # allocate objs_per_slab * (cpu_partial + 1) io_buffers to fully groom
    ```

!!! warning
    The free happens in **worker** context, so without same-CPU pinning the reclaim spray (running in your syscall thread) lands on a different slab and the UAF silently fails. The SQPOLL + `IORING_REGISTER_IOWQ_AFF` + `sched_setaffinity` triad is mandatory, not optional. Also: `nr` (and thus the freed offset) must be chosen so the advanced pointer stays inside mapped slab memory, or the `kfree()` itself oopses.

## Detection

- Reads with `IOSQE_BUFFER_SELECT` targeting `loop_rw_iter` files are anomalous; auditing io_uring opcodes/flags surfaces it.
- `CONFIG_SLUB_DEBUG` / `slub_debug=FZ` red-zoning catches the out-of-object `kfree` offset; KASAN flags the UAF read/write directly.
- Bursts of `setxattr`/`getxattr` paired with blocked FUSE reads are a generic heap-spray tell.

## Mitigation

- Patched in 5.14.7 / 5.10.x stable: `loop_rw_iter()` no longer advances `req->rw.addr` for buffer-select requests.
- `kernel.io_uring_disabled` (6.6+) or seccomp denial of `io_uring_setup` removes the surface.
- `CONFIG_SLAB_FREELIST_HARDENED` / `_RANDOM` and dedicated buffer caches raise the bar for the `kmalloc-32` reclaim.

## References

- [Put an io_uring on it - Exploiting the Linux Kernel (chompie)](https://chomp.ie/Blog+Posts/Put+an+io_uring+on+it+-+Exploiting+the+Linux+Kernel)
- [chompie1337/Linux_LPE_io_uring_CVE-2021-41073 (exploit source)](https://github.com/chompie1337/Linux_LPE_io_uring_CVE-2021-41073)
- [CVE-2021-41073 (SentinelOne vulnerability database)](https://www.sentinelone.com/vulnerability-database/cve-2021-41073/)
