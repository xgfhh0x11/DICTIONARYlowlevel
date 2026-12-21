# timer_list / hrtimer function-pointer hijack

> Corrupt the `function` pointer of a heap-resident `struct timer_list` (or `struct hrtimer`) so that when the timer fires the kernel calls an attacker-chosen address with the timer object itself as the argument.

## Mechanism

!!! note
    `struct timer_list` is the classic low-resolution timer. When it expires, the kernel calls
    its `function` pointer **passing the timer pointer itself as the sole argument** (modern
    signature `void (*function)(struct timer_list *)`). Corrupting `function` therefore makes
    the kernel call an attacker-chosen address with the (attacker-influenceable) timer object as
    `arg0` — ideal for a `mov rsp, [rdi+x]` stack pivot or a one-shot call gadget. The
    high-resolution analogue is `struct hrtimer`, whose callback is
    `enum hrtimer_restart (*function)(struct hrtimer *)` and must return `HRTIMER_NORESTART` or
    `HRTIMER_RESTART`. Both callbacks run from softirq/interrupt context (`__run_timers` /
    `run_timer_softirq` for timer_list; the hrtimer softirq for hrtimer), so hijacked control
    flow executes outside any task context.

## Walkthrough

The struct (verbatim from `include/linux/timer_types.h`):

```c
struct timer_list {
    struct hlist_node   entry;       /* +0x00, 16 bytes */
    unsigned long       expires;     /* +0x10 */
    void                (*function)(struct timer_list *);  /* +0x18 */
    u32                 flags;       /* +0x20 */
#ifdef CONFIG_LOCKDEP
    struct lockdep_map  lockdep_map;
#endif
};
```

1. Use a write primitive (UAF, overflow, or arbitrary write) to overwrite `function` at
   offset `+0x18` with the target address. `expires` at `+0x10` controls *when* it fires —
   arm it so the callback triggers on demand.
2. When the timer fires, the kernel performs the equivalent of `timer->function(timer)`,
   transferring control with `rdi` pointing at the timer object.
3. For `hrtimer`, overwrite the embedded `function` field (a `.text` pointer such as
   `timerfd_tmrproc` during normal operation) and let it expire for the same effect; the
   callback must respect the `enum hrtimer_restart` return convention.

!!! warning
    The callback runs in softirq/IRQ context — "not associated with any task" — so a ROP chain
    typically ends with `msleep()` and a `fork()`/"telefork" trick to recover a privileged
    userspace task rather than returning directly.

## Mitigation

- CFI (`CONFIG_CFI_CLANG` / kCFI) validates the indirect-call target's type signature, blocking
  the call-through to an arbitrary address.
- Because `timer_list`/`hrtimer` are embedded in many heap objects, they are a generic
  write-what-where → control-flow primitive that CFI specifically targets.

## References

- [struct timer_list definition (include/linux/timer_types.h)](https://raw.githubusercontent.com/torvalds/linux/master/include/linux/timer_types.h)
- [CUCTF 2020 Hotrod — hrtimer function-pointer hijack (syst3mfailure)](https://syst3mfailure.io/hotrod/)
