# ExpRace interrupt-raising kernel race

> Deliberately make userspace raise an inter-processor interrupt at the core running a racing thread, forcing it into the IPI/IRQ handler and stretching an otherwise unwinnable race window.

## Mechanism

!!! note
    Many kernel races have a tiny window. ExpRace (Lee, Min, Lee — USENIX Security 2021)
    targets **multi-variable races** where two racing accesses must interleave and thread
    1's window must outlast thread 2's; when `|T1| < |T2|`, brute force fails (the paper
    cites races that resisted brute force for 24 hours). The key insight: intentionally
    *enlarge* the race window using an interrupt. Preemption inside the window would widen
    it, but users cannot control preemption or raise interrupts directly — so ExpRace finds
    four indirect ways for userspace to make a *target* CPU core take an interrupt at the
    right moment, delaying the racing thread by `TExtend` so `|T1 + TExtend| > T2`.

## Walkthrough

Three tasks: `Taskx`/`Tasky` invoke the racing syscalls; `Taskint` fires the interrupt at
the core running the racing thread. The four interrupt mechanisms (paper Table 2):

| Interrupt | Userspace trigger | Targeting state | Requirement |
|---|---|---|---|
| Reschedule IPI | `sched_setaffinity()` (drives `smp_send_reschedule(cpu)`) | scheduler | CPU pinning |
| Func-call IPI (TLB shootdown) | `mprotect()` / `munmap()` | `mm_struct.cpu_bitmap` | shared `mm` |
| Func-call IPI (membarrier) | `membarrier()` | `mm_struct.membarrier_state` | shared `mm` |
| HW interrupt | TCP via `socket()`/`connect()`, or disk I/O | device IRQ affinity | CPU pinning |

For the hardware-interrupt method, read `/proc/irq/#/smp_affinity` to learn which core
serves a device's IRQ, pin tasks accordingly, then time a network request so the NIC's IRQ
lands inside the victim's window — forcing that core into the IRQ handler and switching away
from the racing thread.

!!! warning
    In the paper's evaluation, the **hardware interrupt** method exploited all 10 real-world
    races (TLB shootdown 7/10; membarrier weakest), with a measured extension of
    ~14,103 cycles for HW interrupts — the largest `TExtend`, and why it stays reliable as
    the window grows. Baseline brute force failed all 10 for 24h. The technique also
    generalized to Windows (`SetThreadAffinityMask`) and macOS.

## Mitigation

The races themselves must be fixed (proper locking); ExpRace is a window-widening primitive,
not a vulnerability. Reducing the granularity of `sched_setaffinity`/IRQ-affinity
information, or making preemption inside critical sections less observable, raises the bar
but does not remove the channel.

## References

- [ExpRace: Exploiting Kernel Races through Raising Interrupts (USENIX Security '21 paper)](https://lifeasageek.github.io/papers/yoochan-exprace.pdf)
- [USENIX Security '21 presentation page](https://www.usenix.org/conference/usenixsecurity21/presentation/lee-yoochan)
- [ExpRace slides](https://lifeasageek.github.io/papers/yoochan-exprace-slides.pdf)
