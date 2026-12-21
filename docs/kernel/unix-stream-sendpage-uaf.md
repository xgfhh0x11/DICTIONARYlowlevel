# unix_stream_sendpage UAF (CVE-2023-4622)

> `unix_stream_sendpage()` appends to the peer's last receive-queue skb without holding the queue lock, racing AF_UNIX garbage collection that may be freeing that very skb — a use-after-free escalatable to LPE.

## Mechanism

The AF_UNIX stream `sendpage` implementation (`net/unix/af_unix.c`, `unix_stream_sendpage()`) optimizes zero-copy sends by trying to coalesce new page data onto the **last skb already sitting in the peer socket's receive queue**, instead of always allocating a fresh skb.

!!! note
    The boundary crossed is **object lifetime safety under concurrency** — a Time-of-Check / Time-of-Use race ([double-fetch-user-kernel-toctou.md](double-fetch-user-kernel-toctou.md) is the conceptual cousin). `unix_stream_sendpage()` peeks at and writes into the peer's tail skb *locklessly*. AF_UNIX has a garbage collector that reclaims sockets/skbs caught in in-flight file-descriptor reference cycles. If GC frees the tail skb between the sender's check and its use, the send path operates on freed memory — a [use-after-free.md](../primitive/use-after-free.md) driven by a [race-condition.md](../primitive/race-condition.md). Because skbs and their head data come from kernel slab caches, the freed slot can be reclaimed by an attacker-chosen object.

The upstream fix is commit `790c2f9d15b594350ae9bca7b236f2b1859de02c`, which adds proper locking so the receive queue cannot be mutated by `sendpage` while GC is releasing it. (Mainline later removed `sendpage` infrastructure in favour of `sendmsg`/`MSG_SPLICE_PAGES`, retiring this surface.)

## Walkthrough

High-level reconstruction from the public NVD/distro advisories; no offsets or weaponised primitives reproduced.

1. **Set up the cycle.** Create connected `AF_UNIX` `SOCK_STREAM` socket pairs and pass file descriptors over them so that AF_UNIX GC will consider the sockets as in-flight and eligible for collection.
2. **Race the queue.** From one thread, drive `sendfile()`/`splice()` into the socket so the kernel takes the `unix_stream_sendpage()` coalescing path against the peer's tail skb. From another, trigger garbage collection so it frees that skb concurrently — the unlocked window is the race.

    ```c
    // conceptual: zero-copy send coalesces onto peer tail skb with no queue lock,
    //             while GC may free that skb -> dangling skb is written
    splice(in_fd, NULL, unix_sock_fd, NULL, len, 0);
    ```

3. **Reclaim the freed object.** Win the race so the skb (or its linear data) is freed, then immediately spray a controlled object into the same slab cache to occupy the dangling allocation. Reliability typically relies on heap grooming and, for hardened slab-cache layouts, a [cross-cache-attack.md](cross-cache-attack.md); see also [heap-grooming-feng-shui.md](../primitive/heap-grooming-feng-shui.md).
4. **Escalate.** With the freed slot under attacker control, the subsequent write/operation through the dangling reference is steered toward a privilege-escalation primitive (corrupting a pointer or credential-bearing structure) to reach root.

!!! warning
    The trigger is ordinary, unprivileged socket I/O (`socketpair`, `sendfile`/`splice`) — no special capability or namespace is strictly required, which makes the surface broadly reachable on unpatched kernels.

## Detection

- **Crash telemetry.** Lost races and unreliable reclaim show up as `dmesg` UAF oopses, `general protection fault`, slab-corruption warnings, or KASAN use-after-free reports pointing at `unix_stream_sendpage` / AF_UNIX GC (`unix_gc`).
- **Behavioural signal.** Unprivileged processes performing tight `splice`/`sendfile` loops into AF_UNIX sockets combined with heavy FD-passing (`SCM_RIGHTS`) and many short-lived socketpairs is an unusual pattern an EDR can baseline.
- **Post-exploitation tells.** uid-0 transitions from unprivileged parents, unexpected privileged children, and writes to known escalation targets (`modprobe_path`, `core_pattern`).

## Mitigation

- **Patch.** Apply kernels containing `790c2f9d15b594350ae9bca7b236f2b1859de02c`: e.g. Ubuntu `5.15.0-87.97` / `5.4.0-165.182` / `4.15.0-219.230`, and equivalent Red Hat/SUSE/Oracle/Amazon backports. Kernels new enough to lack `sendpage` are not affected.
- **Reduce exposure.** Where feasible, restrict unprivileged user/network namespaces and apply seccomp filters that block unnecessary `sendfile`/`splice`/`SCM_RIGHTS` usage for untrusted workloads.
- **Defense in depth.** Slab hardening — CONFIG_SLAB_FREELIST_RANDOM, CONFIG_SLAB_FREELIST_HARDENED, CONFIG_INIT_ON_FREE_DEFAULT_ON — and KASAN in test builds raise the cost and detectability of reclaiming the freed skb.

## References

- [CVE-2023-4622 — Ubuntu Security](https://ubuntu.com/security/CVE-2023-4622)
- [CVE-2023-4622 — SUSE](https://www.suse.com/security/cve/CVE-2023-4622.html)
- [CVE-2023-4622 — Amazon Linux ALAS](https://alas.aws.amazon.com/cve/html/CVE-2023-4622.html)
