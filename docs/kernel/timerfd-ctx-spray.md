# timerfd_ctx spray

> Call `timerfd_create()` repeatedly to spray `struct timerfd_ctx` objects into `kmalloc-256`, reclaiming a freed slot; arming the timer plants a known kernel `.text` pointer (`timerfd_tmrproc`) for a KASLR leak or control-flow hijack.

## Mechanism

!!! note
    `timerfd_create(clockid, flags)` allocates a `struct timerfd_ctx` in the **kmalloc-256**
    slab and returns an fd; closing the fd frees it (RCU-deferred via an embedded `rcu_head`).
    To reclaim a freed victim slot of that size, spray `timerfd_create()` calls — each lands a
    fresh `timerfd_ctx` into a hole. Calling `timerfd_settime()` on a `CLOCK_REALTIME` timer
    **arms** the embedded `hrtimer`, setting its `function` pointer to the kernel symbol
    **`timerfd_tmrproc`**. That serves two purposes: reading the reclaimed object leaks a fixed
    `.text` pointer (KASLR base) and the object's own heap address; and overwriting
    `tmr.function` before expiry yields control flow.

## Walkthrough

`struct timerfd_ctx` (kmalloc-256) contains a union of `struct hrtimer` and `struct alarm`
(`tmr`), `ktime_t tintv`, `ktime_t moffs`, a `wait_queue_head_t wqh`, `u64 ticks`, expiry/state
flags, and `struct rcu_head rcu` for deferred free. The exploit-critical field is the embedded
`hrtimer`'s `enum hrtimer_restart (*function)(struct hrtimer *)`, normally `timerfd_tmrproc`.

1. Free the victim object (via the bug's UAF/double-free).
2. Reclaim the slot:

```c
int tfd = timerfd_create(CLOCK_REALTIME, 0);   /* new timerfd_ctx into freed kmalloc-256 slot */
struct itimerspec its = { .it_value = { .tv_sec = 1 } };
timerfd_settime(tfd, 0, &its, NULL);           /* arms timer: tmr.function = timerfd_tmrproc */
```

3. **Leak:** read the reclaimed object; `timerfd_tmrproc` reveals the kernel base, and the timer
   node reveals its own heap address.
4. **Control flow:** with a write primitive, overwrite `tmr.function` and let the timer expire —
   the kernel calls the attacker target (see
   `timer-list-hrtimer-function-pointer-hijack`).

!!! warning
    `timerfd_tmrproc` fires in softirq/IRQ context, so a hijacked chain is "not associated with
    any task"; exploits handle this with `msleep()` in the ROP tail and a `fork()`/"telefork"
    trick. Exact byte offsets of `ticks` / state flags within `timerfd_ctx` are
    build-dependent; the struct uses RCU-based freeing (no `kref` refcount).

## Mitigation

- CFI on the hrtimer callback blocks the fake-`function` call-through.
- Slab freelist randomization/quarantine and dedicated-cache separation reduce reclaim
  reliability. The deterministic `timerfd_tmrproc` pointer also serves defenders as an
  integrity anchor for armed timer objects.

## References

- [CUCTF 2020 Hotrod — timerfd_ctx spray and hrtimer hijack (syst3mfailure)](https://syst3mfailure.io/hotrod/)
- [CVE-2022-1786 — A Journey To The Dawn (kylebot)](https://blog.kylebot.net/2022/10/16/CVE-2022-1786/)
