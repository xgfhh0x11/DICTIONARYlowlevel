# io_uring worker UAF (CVE-2022-29582)

> A concurrency bug between IORING_OP_TIMEOUT and IORING_OP_LINK_TIMEOUT lets io_link_timeout_fn() leave a freed io_kiocb on a link list; overlapping it with an IORING_OP_TEE request corrupts a struct file refcount, yielding a file use-after-free escalated via cross-cache to LPE.

## Mechanism

!!! note
    io_uring requests can be **linked**: a request may carry an `IORING_OP_LINK_TIMEOUT` (LT) that fires if the linked op runs too long. Cancellation of a timeout decrements the request's `refcount_t refs`; the invariant that must hold is that whoever drops the last reference is also the one that **unlinks** the request from its `link_list` before it is freed — so no stale list entry survives. CVE-2022-29582 breaks that ordering: when a plain `IORING_OP_TIMEOUT` (T) and a linked `LT` complete concurrently, T's refcount can reach zero (freeing the request) *before* the hardirq `io_link_timeout_fn()` callback removes LT from the link list. The callback then operates on / leaves behind a **dangling reference** to a freed `io_kiocb`.

Concretely, `io_kill_timeout()` / `io_flush_timeouts()` decrement the timeout's refs during flush, while `io_link_timeout_fn()` runs in hardirq context from the hrtimer. The fix reorders `list_del_init()` ahead of the refcount check in `io_link_timeout_fn()`. The window exists in mainline 5.10–5.12 (and is patched in 5.10.109+ / before 5.17.3).

The freed object:

```c
struct io_kiocb {
    refcount_t      refs;
    struct list_head link_list;   /* the list left dangling */
    /* ... */
    void           *async_data;
};
```

Because the dangling reference lets a *second* request be allocated at the freed `io_kiocb`'s address, and then have its refcount manipulated through `io_fail_links()`, the attacker turns "stale list entry" into "decrement a refcount I don't own" — the route to a `struct file` UAF.

## Walkthrough

The exploit is a multi-worker race (named green / purple / red workers in the writeup):

1. **Open the race window.** Submit T and LT so they complete concurrently across io-wq workers: the "green" worker frees LT before the "purple" worker dereferences it through T's `link_list`, producing a UAF on the `io_kiocb`.
2. **Stabilize the replacement.** A "red" worker allocates `LT'` as an **`IORING_OP_TEE`** request at LT's freed address. `io_tee()` → `do_tee()` *blocks* reading from a pipe, holding the replacement object live across the rest of the race so the stale pointer now refers to a controlled `io_kiocb`.
3. **Corrupt the file refcount.** `io_fail_links()` decrements refs on `LT'` twice; combined with normal cleanup releasing the pipe's `struct file` reference, the final `fput()` frees the `struct file` while userspace still holds the fd — a **file UAF**.
4. **Cross-cache to a controllable cache.** `struct file` lives in the dedicated `filp` cache (not `kmalloc-*`), so free its slab pages back to the page allocator and re-type them:
   - read geometry: `/sys/kernel/slab/filp/objs_per_slab` (≈25), `cpu_partial` (≈13);
   - free enough `filp` objects to overflow the per-CPU partial list and trigger `unfreeze_partials()`, returning empty pages to the buddy allocator;
   - reclaim those pages into `kmalloc-512` using System V message segments (`msg_msgseg`).
5. **Leak KASLR.** Spray `tls_context` objects (256–512 bytes) overlaying `msg_msgseg`; read the `sk_proto` pointer (a `tcp_prot` address, offset ~136) and compute the kernel base.
6. **Code execution.** Corrupt the `tls_context` so `sk_proto` points back to a forged context whose `getsockopt` slot is a stack-pivot gadget; calling `getsockopt(2)` pivots into a ROP chain stored in the object.

??? example "Reading filp cache geometry for the cross-cache step"
    ```sh
    $ cat /sys/kernel/slab/filp/objs_per_slab
    25
    $ cat /sys/kernel/slab/filp/cpu_partial
    13
    # free objs_per_slab * (cpu_partial+1) struct files to push empty
    # filp pages back to the buddy allocator, then spray msg_msgseg to
    # reclaim those pages into kmalloc-512.
    ```

!!! warning
    The race window is extremely narrow (an hrtimer hardirq vs. a worker refcount drop). The exploit widens it by pinning io-wq workers and using a **blocking** `IORING_OP_TEE` on a pipe (`do_tee` sleeps) to hold the replacement object stable. Without the blocking-TEE stabilization the freed slot is reused nondeterministically and the file UAF does not form. This is "Bad io_uring."

## Detection

- KASAN immediately flags the `io_kiocb` use-after-free and the later `struct file` UAF.
- Anomalous combinations — linked `IORING_OP_TIMEOUT` + `IORING_OP_LINK_TIMEOUT` racing with `IORING_OP_TEE` on pipes — are auditable via io_uring opcode tracing.
- Cross-cache tells: rapid drain of the `filp` cache followed by `msgsnd`/`msg_msgseg` and `tls_context` (TLS ULP) allocation bursts.

## Mitigation

- Fixed before 5.17.3 (and backported): `io_link_timeout_fn()` unlinks (`list_del_init`) before dropping the reference, closing the ordering window.
- `kernel.io_uring_disabled` (6.6+) / seccomp denial of `io_uring_setup` removes the surface entirely.
- Cross-cache hardening (`CONFIG_SLAB_FREELIST_RANDOM`, slab page-reuse defenses) raises the cost of the `filp` → `kmalloc-512` re-typing step (see ./cross-cache-attack.md).

## References

- [CVE-2022-29582 — An io_uring vulnerability (ruia-ruia)](https://ruia-ruia.github.io/2022/08/05/CVE-2022-29582-io-uring/)
- [CVE-2022-29582 - An io_uring vulnerability (dayzerosec)](https://dayzerosec.com/vulns/2022/09/20/cve-2022-29582-an-io_uring-vulnerability.html)
- [Bad io_uring: New Attack Surface and New Exploit Technique to Rooting Android (Black Hat US-23)](https://i.blackhat.com/BH-US-23/Presentations/US-23-Lin-bad_io_uring-wp.pdf)
