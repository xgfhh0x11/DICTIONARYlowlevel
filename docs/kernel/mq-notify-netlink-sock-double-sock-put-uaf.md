# mq_notify netlink sock double sock_put UAF (CVE-2017-11176)

> A missing `sock = NULL` on the retry path of `sys_mq_notify()` lets the cleanup code call `sock_put()` a second time on an already-released netlink socket, dropping its refcount to zero early and leaving a dangling `struct sock` to be reclaimed and reused.

## Mechanism

`mq_notify(2)` lets a process register to be told (via a signal or a netlink message) when a message arrives on an empty POSIX queue. When the notification is delivered over a netlink socket, the syscall must pin that socket while it attaches a control skb to it. The bug is a reference-count imbalance on the error/retry path: one reference is dropped twice.

!!! note
    The invariant is the usual one — each `sock_hold()` must be paired with exactly one `sock_put()`, and a pointer whose reference has been dropped must not be reused. The vulnerable `sys_mq_notify()` looks like this (Lexfo, kernels up to 4.11.9):

    ```c
    retry:
        filp = fget(notification.sigev_signo);
        if (!filp) { ret = -EBADF; goto out; }

        sock = netlink_getsockbyfilp(filp);   /* does sock_hold(sock) */
        fput(filp);
        if (IS_ERR(sock)) { ret = PTR_ERR(sock); sock = NULL; goto out; }

        ret = netlink_attachskb(sock, nc, &timeo, NULL);
        if (ret == 1)
            goto retry;                       /* BUG: sock still set, ref already dropped */
        if (ret) { ... goto out; }
    ...
    out:
        ...
        if (sock)
            netlink_detachskb(sock, nc);      /* second sock_put() on a stale sock */
    ```

    The reference accounting:

    - `netlink_getsockbyfilp()` takes a reference with `sock_hold()`.
    - `netlink_attachskb()` returns `1` when the socket's receive buffer is full and it had to sleep/wake — and on that return path it **already drops the reference** (`sock_put()`), expecting the caller to re-acquire on retry.
    - The vulnerable code does `goto retry` *without clearing `sock`*. If `fget()` then fails (e.g. the attacker closes the fd between iterations), control jumps to `out:` with `sock` still pointing at the now-unreferenced socket, and `netlink_detachskb()` performs a **second** `sock_put()`.

    Two `sock_put()` for one `sock_hold()` drives the refcount to zero one step early; the `struct sock` is freed while a legitimate user still holds it. The result is a classic use-after-free / dangling-pointer on a netlink `struct sock` (this is a [refcount-imbalance-uaf](refcount-imbalance-uaf.md)). The official fix is a single line:

    ```c
        if (ret == 1) {
    +       sock = NULL;
            goto retry;
        }
    ```

    Clearing `sock` makes the `if (sock) netlink_detachskb(...)` at `out:` a no-op on retry, restoring the 1:1 balance.

## Walkthrough

The bug is reached entirely from unprivileged userspace; the hard part is *winning the race* that forces `netlink_attachskb()` to return `1` and *then* failing the next `fget()`.

1. Create a netlink socket and make its receive buffer full so that `netlink_attachskb()` blocks and returns the retry value `1` rather than `0`. Lexfo does this by setting a tiny `SO_RCVBUF` and flooding the socket so the next attach must sleep.

2. Register the notification on a POSIX mqueue, pointing `sigev_signo` at the netlink socket fd:

   ```c
   struct sigevent sigev = {0};
   sigev.sigev_notify = SIGEV_THREAD;       /* netlink-backed delivery */
   sigev.sigev_signo  = netlink_fd;         /* fd of the full netlink sock */
   /* ...sigev_value carries the netlink cookie... */
   mq_notify(mqdes, &sigev);                /* enters the vulnerable retry loop */
   ```

3. From a second thread, while the first is parked inside `netlink_attachskb()` (which will return `1`), **close `netlink_fd`** so that the subsequent `fget()` after `goto retry` fails with `-EBADF`. That sends the first thread to `out:` with a stale `sock`, triggering the second `sock_put()`.

   !!! warning
       This is a tight race. Lexfo stabilises it by single-stepping the scheduler-sensitive window (controlling when the attaching thread wakes) and by using a blocking-then-unblock pattern on the netlink buffer. Without that control the second `fget()` usually succeeds and the bug does not fire. Reliability work — not the trigger itself — is the bulk of the exploit.

4. The freed `struct sock` is now dangling. Reclaim its slab slot with a controllable object of the same `kmalloc` size and shape (Lexfo grooms the socket's cache and overlays a forged `sock`/`netlink_sock`), then drive an operation through the dangling pointer to gain an arbitrary-call primitive, and from there ring-0 code execution. Practical spray objects for this size class include mqueue messages — see [mqueue-object-spray](mqueue-object-spray.md) and [setxattr-userfaultfd-universal-heap-spray](setxattr-userfaultfd-universal-heap-spray.md).

   ??? example "Refcount timeline (one hold, two puts)"
       ```
       netlink_getsockbyfilp()  : sock_hold()   refcount 1 -> 2
       netlink_attachskb() == 1 : sock_put()    refcount 2 -> 1   (buffer full, retry)
       goto retry; fget() fails : (sock NOT cleared)
       out: netlink_detachskb() : sock_put()    refcount 1 -> 0   -> FREED
       ...later legitimate use  : use-after-free on struct sock
       ```

## Detection

- The fix is a one-line refcount correction; build/patch scanners can key on the presence of `sock = NULL;` before `goto retry` in `ipc/mqueue.c:sys_mq_notify`.
- At runtime, `CONFIG_REFCOUNT_FULL` / the saturating `refcount_t` conversion turns the premature drop-to-zero and subsequent inc-from-zero into a `WARN`, surfacing the imbalance instead of silently freeing.
- KASAN flags the use-after-free read/write on the netlink `struct sock` slab object.

## Mitigation

- Apply the upstream fix (commit adding `sock = NULL;` on the `ret == 1` retry path); all maintained distro kernels carry it since mid-2017.
- Generic hardening reduces exploitability of the resulting UAF: `SLAB_FREELIST_RANDOM`/`HARDENED`, `init_on_free`, and refcount saturation (`refcount_t`) make the dangling-`sock` reuse far less deterministic.
- The class fix is replacing hand-rolled `atomic_t` socket refcounting with checked `refcount_t`, which converts the off-by-one into a detectable saturation rather than a free.

## References

- [CVE-2017-11176: A step-by-step Linux Kernel exploitation (part 1/4) — Lexfo](https://blog.lexfo.fr/cve-2017-11176-linux-kernel-exploitation-part1.html)
- [CVE-2017-11176: A step-by-step Linux Kernel exploitation (part 2/4) — Lexfo](https://blog.lexfo.fr/cve-2017-11176-linux-kernel-exploitation-part2.html)
