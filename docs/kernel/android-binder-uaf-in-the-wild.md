# Android Binder UAF in-the-wild (CVE-2019-2215)

> "Bad Binder" — freeing a `binder_thread` while epoll still points at its embedded wait queue yields a list-unlink primitive used in real in-the-wild Android privilege escalation.

## Mechanism

!!! note "The embedded wait queue that outlives its struct"
    Each binder client thread is a `struct binder_thread` (in
    `drivers/android/binder.c`). It embeds a wait queue head:
    `wait_queue_head_t wait`. When a process polls the binder fd via epoll,
    `binder_poll()` hands epoll a pointer *into* that embedded `wait` member so
    epoll can later be notified and can register/unregister itself on the queue.

    The lifetime bug: the `BINDER_THREAD_EXIT` ioctl calls
    `binder_thread_release()`, which **frees the whole `binder_thread`** — and
    therefore the embedded `wait` queue — but epoll is never told. epoll keeps a
    dangling pointer to a `wait_queue_head_t` that no longer exists. The invariant
    "no external subscriber may hold a pointer past the object's free" is broken:
    binder frees the queue unilaterally while epoll is still a subscriber.

    When epoll subsequently touches that queue — for example during its own
    teardown — it runs `remove_wait_queue()` / `__remove_wait_queue()`, which does
    a `list_del()` on the `task_list` inside the freed queue. That is the heart of
    the primitive: a controlled **list unlink** (`list_del`) operating on freed,
    and now reallocated, attacker-shaped memory. `list_del(entry)` performs
    `entry->next->prev = entry->prev` and `entry->prev->next = entry->next`, i.e.
    it writes a value you control to an address you control once you own the
    contents of the reclaimed object. From there the canonical path is to corrupt
    a neighbouring `task_struct` / `addr_limit` to gain kernel read/write, then
    overwrite credentials for root.

    The reason this CVE matters historically is *patch lag*: the bug was fixed
    upstream in **February 2018** (Linux 4.14 era, also 3.18/4.4/4.9 stable), but
    the fix never propagated into Android Security Bulletins until October 2019,
    so shipping devices (Pixel 2, Galaxy S7/S8/S9, Huawei P20, etc.) stayed
    vulnerable and an exploit was found being used in the wild.

## Walkthrough

The trigger is tiny and reachable from an unprivileged app. The well-known
syscall sequence (from the Project Zero RCA) frees `binder_thread` while epoll
still references its wait queue:

```c
int binder_fd = open("/dev/binder", O_RDONLY);
int epfd = epoll_create(1000);

struct epoll_event event = { .events = EPOLLIN };
epoll_ctl(epfd, EPOLL_CTL_ADD, binder_fd, &event);   /* epoll registers on thread->wait */

/* Frees the binder_thread (and its embedded wait queue) out from under epoll */
ioctl(binder_fd, BINDER_THREAD_EXIT, NULL);          /* 0x40046208ul */

/* Removing the watch now touches freed memory -> list_del on a dangling wait queue */
epoll_ctl(epfd, EPOLL_CTL_DEL, binder_fd, &event);
```

Step by step:

1. `open("/dev/binder")` allocates a `binder_proc`; the first ioctl that needs a
   thread lazily creates the `binder_thread` with its embedded `wait`.
2. `EPOLL_CTL_ADD` causes `binder_poll()` to add an epoll waiter onto
   `thread->wait` — epoll now stores a pointer into the thread object.
3. `BINDER_THREAD_EXIT` → `binder_thread_release()` frees the `binder_thread`.
   epoll's pointer is now dangling (use-after-free condition created).
4. Reclaim the freed slot with a controlled object so the wait queue's
   `task_list.next/prev` are attacker-chosen addresses.
5. `EPOLL_CTL_DEL` (or epoll close) runs `__remove_wait_queue()` →
   `list_del()` → the controlled write.

??? example "Expected kernel symptom on a KASAN build"
    ```
    BUG: KASAN: use-after-free in remove_wait_queue+0x...
    Write of size 8 at addr ffffffc0xxxxxxxx by task poc/...
    Freed by task poc:
      binder_thread_dec_tmpref
      binder_thread_release
      binder_ioctl  (BINDER_THREAD_EXIT)
    ```
    Without KASAN, the unlink silently corrupts whatever was reallocated into the
    freed `binder_thread` slot, which the exploit turns into an `addr_limit`
    overwrite and then a [commit-creds](commit-creds.md)-style root escalation.

## Detection

- KASAN flags the use-after-free directly at `remove_wait_queue` /
  `__remove_wait_queue` with a free stack ending in `binder_thread_release`.
- The `open /dev/binder → epoll_ctl ADD → BINDER_THREAD_EXIT → epoll_ctl DEL`
  pattern is a tight, distinctive signature for syscall-trace based detection.

## Mitigation

- Ensure an Android security patch level of **2019-10-06** or later (the fix
  removes the epoll waiter when the thread is released).
- Generic kernel hardening (SLAB randomization, `init_on_free`,
  hardened usercopy) raises the cost of reclaiming the freed `binder_thread`.

## References

- [Project Zero: CVE-2019-2215 Root Cause Analysis](https://googleprojectzero.github.io/0days-in-the-wild/0day-RCAs/2019/CVE-2019-2215.html)
- [Project Zero: Bad Binder — Android In-The-Wild Exploit (Maddie Stone)](https://projectzero.google/2019/11/bad-binder-android-in-wild-exploit.html)
- [Analyzing Android's CVE-2019-2215 (/dev/binder UAF) — dayzerosec](https://dayzerosec.com/blog/2019/11/07/analyzing-androids-cve-2019-2215-dev-binder-uaf.html)
