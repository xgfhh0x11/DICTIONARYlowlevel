# io_uring linked poll/timeout hrtimer UAF (CVE-2023-3389)

> Racing an io_uring poll-cancel against a linked timeout lets the timeout's `hrtimer` callback run on an `io_kiocb` that has already been freed, a use-after-free that escalates to root.

## Mechanism

io_uring lets you *link* SQEs so they run as a chain. A special opcode, `IORING_OP_LINK_TIMEOUT`, attaches a timeout to the request that precedes it in the chain: if the linked request does not complete within the deadline, the timeout fires and cancels it. The timeout is backed by a real `struct hrtimer` stored in the request's `struct io_timeout_data`, and the linked request is flagged `REQ_F_LINK_TIMEOUT`.

!!! note
    The invariant the kernel must uphold is: **the `hrtimer` of a linked timeout must never fire on (or be disarmed against) an `io_kiocb` after that request has been completed and freed.** Two paths can complete the head request — the linked timeout's own `hrtimer` callback (`io_link_timeout_fn`), and an explicit cancellation such as cancelling/removing a poll request (`IORING_OP_POLL_ADD` armed earlier in the chain). These two paths run under different locking, so they can interleave. If a poll-cancel completes and frees the linked `io_kiocb` at the same moment the linked timeout is being armed or its `hrtimer` is being processed, one side operates on freed memory: a use-after-free centred on the `hrtimer`/`io_timeout_data` embedded in the request.

!!! warning
    The freed object is the `io_kiocb` (request) that owns the timer. Because the race window is small, real exploits widen it and groom the kmalloc cache so the freed request slot is reclaimed by an attacker-controlled object before the dangling timer touches it.

## Walkthrough

From the Red Hat advisory and Querijn Voet's "LinkedPoll" writeup:

1. Submit a chain whose head is a poll request (`IORING_OP_POLL_ADD`) followed by an `IORING_OP_LINK_TIMEOUT` SQE, so the head carries `REQ_F_LINK_TIMEOUT` and a pending `hrtimer`.
2. From another thread, cancel/remove the poll request (e.g. via the async cancel path) at the same instant the linked timeout machinery (`io_link_timeout_fn` / arm-linked-timeout) touches the head `io_kiocb`.
3. The two completion paths race: the request is freed by one while the other still references its `hrtimer`/`io_timeout_data` — a UAF in the hrtimer.
4. Reclaim the freed slab slot with a controlled object and pivot the dangling timer/request into a write primitive for privilege escalation.

??? example "Affected versions and fix"
    Vulnerable: Linux 5.13–6.3 inclusive, and the 5.10.162–5.10.184 stable line. Fixed by mainline commit `ef7dfac51d8ed961b742218f526bd589f3900a59` (backported to 5.10 as `4716c73b188566865bdd79c3a6709696a224ac04` and to 5.15 as `0e388fce7aec40992eadee654193cad345d62663`). The timeout/hrtimer code lives in `io_uring/timeout.c` (`io_link_timeout_fn`, `io_timeout_data`).

## Detection

KASAN reports a use-after-free with a free/use stack passing through `io_link_timeout_fn` or the hrtimer expiry path while an async poll cancel is in flight. The version range plus an io_uring linked-timeout workload is the practical indicator.

## Mitigation

Update to a fixed kernel (≥ 6.4, or the stable backports above). Where io_uring is not needed, restrict it: set `kernel.io_uring_disabled=2` (sysctl, 6.6+) or deny `io_uring_setup`/`io_uring_register` via seccomp, which removes the linked-timeout path entirely.

## References

- [CVE-2023-3389 Detail (NVD)](https://nvd.nist.gov/vuln/detail/CVE-2023-3389)
- [CVE-2023-3389: Racing a io_uring cancel poll request with a linked timeout can cause a UAF in a hrtimer (Red Hat Bugzilla)](https://bugzilla.redhat.com/show_bug.cgi?id=CVE-2023-3389)
- [CVE-2023-3389 — LinkedPoll (Querijn Voet)](https://qyn.app/posts/CVE-2023-3389/)
- [linux/io_uring/timeout.c (torvalds/linux)](https://github.com/torvalds/linux/blob/master/io_uring/timeout.c)
