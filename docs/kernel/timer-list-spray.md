# timer_list spray

> Spray heap objects that embed a kernel timer (whose `function` pointer is later overwritten) to reclaim a freed slab slot and groom the heap into a predictable layout.

## Mechanism

!!! note
    A bare `struct timer_list` (or `struct hrtimer`) is rarely a freestanding heap allocation —
    it is almost always **embedded** inside a larger object. So "timer_list spray" in practice
    means *spraying a container object that embeds a timer whose `function` pointer can be
    overwritten* (for example `timerfd_ctx`, which embeds an `hrtimer`, or POSIX-timer
    `k_itimer` objects). The reclaim invariant is the same as any SLUB spray: free the victim,
    then allocate many same-size objects so one lands in the freed slot; if that object embeds a
    timer, you now control a callback pointer that the kernel will later invoke.

## Walkthrough

A reliable layout is built with the "dig and fence" grooming method (from the CVE-2022-1786
writeup), then a timer-bearing object is dropped into a controlled hole:

1. **Dig + fence** — fully occupy a target slab page with attacker-controlled objects (e.g. 16
   `msg_msgseg` objects per `kmalloc-256` page), then free one object from the middle to create
   a controlled hole; repeat ~64 times to produce many holes each surrounded by fence objects.
2. **Reclaim with a timer object** — allocate the timer-bearing container into a hole, e.g.:

```c
int tfd = timerfd_create(CLOCK_REALTIME, 0);  /* allocates timerfd_ctx (embeds hrtimer) */
```

3. The reclaimed object's embedded timer `function` (and the object's own heap address) become
   a KASLR leak source and a control-flow primitive once overwritten (see
   `timer-list-hrtimer-function-pointer-hijack`).

!!! warning
    A distinct "spray bare `timer_list`" primitive is not a standard documented technique —
    exploitation sprays *containers* that embed a timer. Treat the freestanding-timer framing as
    conceptual.

## Mitigation

- `CONFIG_SLAB_FREELIST_RANDOM`, freelist hardening, and slab quarantine reduce spray
  reliability.
- Dedicated/segregated caches make cross-type reclaim of a timer-bearing object harder.

## References

- [CVE-2022-1786 — A Journey To The Dawn (kylebot, dig/fence grooming)](https://blog.kylebot.net/2022/10/16/CVE-2022-1786/)
- [CUCTF 2020 Hotrod — timerfd_ctx / hrtimer reclaim (syst3mfailure)](https://syst3mfailure.io/hotrod/)
