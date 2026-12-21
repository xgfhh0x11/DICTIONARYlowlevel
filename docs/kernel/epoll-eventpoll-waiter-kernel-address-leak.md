# EPOLL/eventpoll waiter kernel address leak

> Registering an fd into an epoll instance allocates a wait structure holding the kernel `.text` pointer `ep_poll_callback` and heap list pointers; an infoleak over that object defeats KASLR.

## Mechanism

!!! note
    When a process adds an fd to an epoll instance, the kernel allocates a `struct
    eppoll_entry` containing a `wait_queue_entry` whose `.func` is set to the kernel
    function `ep_poll_callback`. Leaking that one qword via a separate infoleak (OOB read,
    UAF read, uninitialized disclosure) reveals the kernel `.text` base; the structure's
    list/`whead`/`base` pointers reveal kernel heap addresses.

The relevant upstream structure (`fs/eventpoll.c`):

```c
struct eppoll_entry {
    struct eppoll_entry *next;      /* link to next in epitem->pwqlist */
    struct epitem       *base;      /* the owning epitem (heap ptr)    */
    wait_queue_entry_t   wait;      /* .func = ep_poll_callback (.text)*/
    wait_queue_head_t   *whead;     /* target file's wait queue head   */
};
```

`ep_ptable_queue_proc()` allocates it from the dedicated `pwq_cache` slab and registers the
callback:

```c
pwq = kmem_cache_alloc(pwq_cache, GFP_KERNEL);
init_waitqueue_func_entry(&pwq->wait, ep_poll_callback);  /* writes .text ptr */
pwq->whead = whead;
pwq->base  = epi;
add_wait_queue(whead, &pwq->wait);   /* links wait.entry into heap list */
```

Because `pwq_cache` is a fixed size class and `ep_poll_callback` is a known symbol offset
from the kernel base, these objects are a reliable spray + leak target.

## Walkthrough

```c
int epfd = epoll_create1(0);
struct epoll_event ev = { .events = EPOLLIN, .data.u64 = 0 };
/* target_fd is an fd whose .poll calls poll_wait (pipe, eventfd, socket, ...) */
epoll_ctl(epfd, EPOLL_CTL_ADD, target_fd, &ev);  /* allocates eppoll_entry,
                                                    writes ep_poll_callback */
```

Spray many such registrations to populate `pwq_cache` (or fill holes next to a vulnerable
object), then trigger the separate infoleak bug to read over an `eppoll_entry`:

- reading `wait.func` (== `ep_poll_callback`) -> kernel `.text` base, defeating KASLR;
- reading `whead`, `base`, or the `wait.entry.{next,prev}` list pointers -> kernel heap addresses.

!!! warning
    A real-world case where these structures matter is CVE-2019-2215 (Android `/dev/binder`
    UAF): a freed `binder_thread`'s inline wait queue leaves the registered `eppoll_entry`
    with a dangling `whead`/`wait.entry`, and epoll teardown dereferences it. The passive
    "spray eventpoll, leak `ep_poll_callback`" pattern is built directly on the
    `fs/eventpoll.c` mechanics above.

## Mitigation

Hashed `%pK` and pointer sanitization do not protect a *raw* object read by a bug, so the
real defenses are eliminating the upstream infoleak, KASLR/FG-KASLR, and slab freelist
hardening that makes adjacency less deterministic.

## References

- [Linux kernel source: fs/eventpoll.c (eppoll_entry, ep_ptable_queue_proc, ep_poll_callback)](https://github.com/torvalds/linux/blob/master/fs/eventpoll.c)
- [Android Kernel Exploitation: Root Cause Analysis (epoll/eppoll_entry leak primitives)](https://cloudfuzz.github.io/android-kernel-exploitation/chapters/root-cause-analysis.html)
- [Analyzing Android's CVE-2019-2215 (/dev/binder UAF) (dayzerosec)](https://dayzerosec.com/blog/2019/11/07/analyzing-androids-cve-2019-2215-dev-binder-uaf.html)
