# ALSA sequencer UAF (CVE-2017-11176)

> `mq_notify()` forgets to NULL the `sock` pointer before its `retry` jump, so a racing `close()` lets the exit path call `sock_put()` a second time on a netlink socket — a refcount-driven use-after-free turned into an arbitrary call and root.

## Mechanism

!!! note "Why a missing `sock = NULL` is a double `sock_put()` UAF"
    `sys_mq_notify()` wires a POSIX message-queue notification to a netlink
    socket. The relevant skeleton:

    ```c
    sock = NULL;
    retry:
        filp = fget(notification.sigev_signo);
        if (!filp) { ret = -EBADF; goto out; }
        sock = netlink_getsockbyfilp(filp);   // takes a ref on the sock
        fput(filp);
        if (IS_ERR(sock)) { sock = NULL; goto out; }

        timeo = MAX_SCHEDULE_TIMEOUT;
        ret = netlink_attachskb(sock, nc, &timeo, NULL);
        if (ret == 1)
            goto retry;                       // BUG: sock not reset to NULL
        ...
    out:
        if (sock)
            netlink_detachskb(sock, nc);      // sock_put() again
    ```

    The contract of `netlink_attachskb()` is the trap: when the target socket's
    receive buffer is full it **drops the reference it was given and returns 1**
    to ask the caller to retry:

    ```c
    // netlink_attachskb(): receive queue congested
    sock_put(sk);   // ref released
    return 1;       // "please retry"
    ```

    So on `ret == 1` the reference `netlink_getsockbyfilp()` took has *already*
    been released. The correct retry must re-acquire it from scratch — which it
    would, *if* `sock` were reset. But the code jumps to `retry` with `sock`
    still pointing at the (now under-referenced) socket. If a second thread
    `close()`s the netlink fd in the race window, the retry's
    `fget()` returns NULL and the code falls to `out:` with the stale `sock`
    non-NULL, so `netlink_detachskb()` runs **one more `sock_put()`** than the
    refcount can afford.

    The invariant broken: **a pointer whose reference has been handed back must
    be cleared before any path can release it again.** The extra `sock_put()`
    drops `sk_refcnt` to zero prematurely and frees the `struct netlink_sock`
    while a dangling pointer to it still exists — a textbook
    [use-after-free](../primitive/use-after-free.md) born from a
    [refcount imbalance](refcount-imbalance-uaf.md). The companion KB note
    [mq-notify-netlink-sock-double-sock-put-uaf](mq-notify-netlink-sock-double-sock-put-uaf.md)
    catalogs the same bug as a reusable primitive. (CVE-2017-11176 affects the
    netlink/mqueue path; "ALSA sequencer" is an alias under which the bug
    circulates.)

## Walkthrough

Lexfo's four-part series builds a full PoC → root exploit on a SLAB kernel.
The phases:

Step 1 — trigger the double free deterministically. Two threads race: one
thread keeps `mq_notify()` looping on a *congested* netlink socket (so
`netlink_attachskb()` returns 1), the other `close()`s the fd in the window so
the retry's `fget()` fails and the exit path double-`sock_put()`s:

```c
// thread A: keep the recv queue full so attachskb returns 1, then loop in retry
mq_notify(mqd, &sev_netlink_congested);
// thread B (during the retry window):
close(netlink_fd);     // next fget() -> NULL, out: runs netlink_detachskb()
// -> sk_refcnt hits 0 early; struct netlink_sock is freed but still referenced
```

Step 2 — reallocate the freed `netlink_sock` with controlled bytes. The freed
object lives in a kmalloc slab; spray a same-sized, user-controlled object to
land attacker data over it (the writeup drives the netlink hashtable
reallocation / wait-queue path; a generic spray such as
[sendmsg ancillary data](sendmsg-ancillary-data-spray.md) or msg_msg fills the
same role):

```c
// occupy the just-freed slab object with attacker-controlled content
spray_same_size_object(fake_netlink_sock_bytes);
```

Step 3 — turn the UAF into an arbitrary call. The reallocated object's embedded
**wait queue** is the lever: a wait queue entry has a `func` function pointer
invoked by `__wake_up_common()`. Driving a wake-up on the corrupted socket
calls attacker-controlled `func`:

```text
netlink_setsockopt(...) -> wake_up -> __wake_up_common() walks wait queue
-> entry->func()  with attacker-controlled pointer  ==  arbitrary call
```

The PoC observed the dispatch as `call QWORD PTR [rax+0x10]`, so the fake object
is laid out to control `[rax+0x10]`.

Step 4 — pivot and escalate. The arbitrary call lands on a stack-pivot gadget
(`xchg eax, esp` class), runs a short ROP chain that clears CR4.SMEP
(bit 20), then returns to userland code that calls the payload:

```c
commit_creds(prepare_kernel_cred(NULL));   // payload: become root
```

See [commit-creds](commit-creds.md) for this final credential-overwrite step.

Step 5 — recover. The exploit repairs the dangling references / pointers it
corrupted so the kernel survives, then drops a root shell:

```text
# id
uid=0(root) gid=0(root) ...
```

??? example "The patch is one line"
    The upstream fix simply clears the pointer before retrying, restoring the
    invariant:

    ```c
    if (ret == 1) {
        sock = NULL;    // fix: re-acquire from scratch on retry
        goto retry;
    }
    ```

    With `sock` NULL'd, the only `sock_put()` that runs at `out:` corresponds to
    a reference the function still legitimately holds, so refcounting stays
    balanced and the object is never freed early.

## Detection

- **KASAN** on a debug kernel flags the use-after-free on `struct netlink_sock`
  the moment the second `sock_put()` / dangling use occurs.
- **refcount_t hardening**: with `CONFIG_REFCOUNT_FULL`, an underflow on the
  socket refcount is detected/saturated, neutralizing the double-put.
- Anomalous `mq_notify()` + rapid `close()` racing on netlink fds from one
  process is an exploit-shaped pattern.

## Mitigation

- Patch to a kernel ≥ 4.11.9 fix (the one-line `sock = NULL` commit).
- Build with `CONFIG_REFCOUNT_FULL` / hardened `refcount_t` to convert the
  refcount underflow into a safe saturation instead of a free.
- Generic UAF hardening (SLAB freelist randomization, hardened usercopy,
  `init_on_free`) raises the cost of the reallocation/spray steps.

## References

- [Lexfo — CVE-2017-11176: A step-by-step Linux Kernel exploitation (part 1/4)](https://blog.lexfo.fr/cve-2017-11176-linux-kernel-exploitation-part1.html)
- [Lexfo — CVE-2017-11176: A step-by-step Linux Kernel exploitation (part 4/4)](https://blog.lexfo.fr/cve-2017-11176-linux-kernel-exploitation-part4.html)
- [Red Hat Bugzilla 1470659 — CVE-2017-11176 UAF in sys_mq_notify()](https://bugzilla.redhat.com/show_bug.cgi?id=1470659)
- [CVE Details — CVE-2017-11176](https://www.cvedetails.com/cve/CVE-2017-11176/)
