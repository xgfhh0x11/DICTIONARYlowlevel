# io_uring SQPOLL technique

> Use IORING_SETUP_SQPOLL plus worker/thread affinity pinning to force kernel-side submission and reclaim to happen on one CPU, so a freed object and its replacement land on the same SLUB per-CPU slab — turning a flaky cross-CPU UAF into a reliable one.

## Mechanism

!!! note
    The SLUB allocator is **per-CPU**: each CPU keeps an active slab (`kmem_cache_cpu.freelist`) for a given cache (e.g. `kmalloc-32`). When you `kfree()` an object, it returns to *whatever CPU's* freelist is current at that moment; the next `kmalloc()` of the same size on a *different* CPU pulls from a *different* slab page. So if a use-after-free frees a victim object on CPU A but your reclaim spray runs on CPU B, the spray cannot land on the dangling object — the slabs never overlap. Reliability of any heap UAF therefore depends on co-locating the free and the realloc on **one** CPU.

io_uring makes co-location hard because work is dispatched to **io-wq worker kthreads** that can run on any CPU, and `io_uring_enter(2)` submission runs in the caller's context on yet another CPU. The SQPOLL technique removes that nondeterminism with three knobs:

- **`IORING_SETUP_SQPOLL`** — at ring setup, the kernel spawns a dedicated *submission-queue polling* kthread (`io_sq_thread`). It busy-polls the SQ ring; userspace submits simply by writing an SQE and advancing the tail, with **no `io_uring_enter` syscall** at all. Submission therefore always executes in the single SQPOLL kthread's context, not in arbitrary syscall contexts.
- **`IORING_REGISTER_IOWQ_AFF`** — registers a CPU affinity mask for the ring's io-wq worker pool, pinning the workers that execute blocking ops (the ones that free the victim) to a chosen CPU.
- **`sched_setaffinity(2)`** — pins the *exploit* threads doing the reclaim spray to that same CPU.

With all three aligned, the object free (done by the pinned worker / SQPOLL thread) and the reclaim allocation (done by the pinned exploit thread) draw from the **same per-CPU slab**, so the spray reliably reoccupies the freed slot. This is the enabling primitive behind the CVE-2021-41073 exploit, but it generalizes to any io_uring-driven UAF where the free happens in worker context.

## Walkthrough

Set up an SQPOLL ring and pin everything to CPU 0.

```c
#include <liburing.h>
#include <sched.h>

struct io_uring ring;
struct io_uring_params p = {0};
p.flags = IORING_SETUP_SQPOLL;     /* spawn the SQ poller kthread */
p.sq_thread_idle = 2000;           /* ms before the poller sleeps */
io_uring_queue_init_params(256, &ring, &p);

/* 1. pin io-wq workers (the ones that run blocking ops) to CPU 0 */
cpu_set_t aff; CPU_ZERO(&aff); CPU_SET(0, &aff);
io_uring_register_iowq_aff(&ring, sizeof(aff), &aff);

/* 2. pin THIS thread (the reclaim sprayer) to CPU 0 as well */
sched_setaffinity(0, sizeof(aff), &aff);
```

Submitting without a syscall (the SQPOLL property): prepare an SQE, then just advance the tail — the poller picks it up.

```c
struct io_uring_sqe *sqe = io_uring_get_sqe(&ring);
io_uring_prep_readv(sqe, fd, iov, 1, 0);
io_uring_submit(&ring);   /* with SQPOLL this only writes the ring tail; no enter(2) */
```

!!! warning
    `IORING_SETUP_SQPOLL` requires `CAP_SYS_ADMIN` on kernels before 5.11. From 5.11 onward an **unprivileged** user can set it. If you also need the worker to wake, the poller may have gone idle (`sq_thread_idle` elapsed) — in that case `io_uring_submit` *does* issue an `io_uring_enter` with `IORING_ENTER_SQ_WAKEUP`, momentarily breaking the "no syscall" property. Keep traffic flowing to keep the poller hot.

Verify the affinity actually took effect by reading the worker kthread's CPU:

```sh
# the io_uring poller / workers appear as iou-sqp-<pid> and iou-wrk-<pid>
$ ps -eLo pid,tid,psr,comm | grep iou-
  1337  1338   0 iou-sqp-1337     # psr column == 0 -> running on CPU 0
  1337  1339   0 iou-wrk-1337
```

Confirm the free and realloc share a slab by watching the per-CPU freelist count for the target cache before and after the spray:

??? example "Observing same-CPU slab reuse (kmalloc-32)"
    ```sh
    $ cat /sys/kernel/slab/kmalloc-32/cpu_slabs
    1 N0=1                      # one active per-cpu slab on node 0

    # trigger the UAF free (pinned worker), then spray N reclaim objects
    # pinned to the same CPU. If co-location worked, the freed slot is
    # immediately handed back to the very next same-size alloc:
    #   free(victim) -> kmem_cache_cpu.freelist head = victim
    #   kmalloc(32)  -> returns victim   <-- overlap achieved
    ```

The registered-file angle: SQPOLL is commonly paired with **registered (fixed) files** (`IORING_REGISTER_FILES`), where the ring caches `struct file *` in `ctx->file_table`. If a UAF lets you reclaim the slot a registered file pointed at, you get a `struct file` type confusion driven entirely by the kernel-side poller — hence the alias "registered file UAF via SQPOLL".

## Detection

- Unusual `iou-sqp-*` / `iou-wrk-*` kthreads spinning at 100% on a pinned CPU (the SQPOLL poller busy-polls) is observable in `top`/`ps`.
- Auditing `io_uring_setup(2)` with `IORING_SETUP_SQPOLL` and `io_uring_register(2)` with `IORING_REGISTER_IOWQ_AFF` flags via `seccomp`/`audit` flags exploit-relevant configuration.
- SLUB debug (`slub_debug=FZ`) or `CONFIG_SLAB_FREELIST_HARDENED` will perturb the deterministic freelist reuse this technique relies on.

## Mitigation

- Disabling io_uring entirely (`sysctl kernel.io_uring_disabled=2`, added in 6.6) removes the primitive.
- `kernel.io_uring_group` / Landlock / seccomp restricting `io_uring_setup` denies SQPOLL to untrusted code.
- `CONFIG_SLAB_FREELIST_RANDOM` and per-CPU freelist hardening reduce the determinism of "freed slot returns to next alloc," weakening (not removing) the co-location guarantee.

## References

- [Put an io_uring on it - Exploiting the Linux Kernel (chompie)](https://chomp.ie/Blog+Posts/Put+an+io_uring+on+it+-+Exploiting+the+Linux+Kernel)
- [chompie1337/Linux_LPE_io_uring_CVE-2021-41073 (exploit source)](https://github.com/chompie1337/Linux_LPE_io_uring_CVE-2021-41073)
