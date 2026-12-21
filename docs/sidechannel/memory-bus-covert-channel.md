# Memory Bus Covert Channel

> A cross-core / cross-VM covert channel built on bus locking: atomic operations on cache-line-split (exotic) addresses assert a global memory-bus lock (or coherence-directory contention on modern CPUs), observed as memory-latency by another core.

## Mechanism

The memory-bus covert channel comes from "Whispers in the Hyper-space:
High-speed Covert Channel Attacks in the Cloud" (Wu, Xu, Wang; USENIX Security
2012). Classic cache covert channels need the sender and receiver to agree on
precise cache-line addressing, which is hard across VMs that do not share memory.
The memory-bus channel removes that requirement by signalling through a
*global*, system-wide resource that every core contends for.

!!! note "The invariant: a LOCKed atomic on a cache-line-split operand must serialize all of memory"
    x86 atomic instructions (the `LOCK` prefix) guarantee an operation completes
    uninterrupted. Normally the CPU implements this cheaply by **locking just the
    one cache line** the operand lives in. But if the operand is **"exotic"** —
    an unaligned address that *spans two cache lines* — cache-line locking cannot
    guarantee atomicity, so the processor falls back to asserting a **global bus
    lock** that stalls memory access for the whole system. That global stall is
    observable by any other core as increased memory latency.

    The sender modulates this: locking the bus to send a `1`, staying quiet to
    send a `0`. The receiver continuously performs **timed uncached memory
    accesses** and reads the bit off the latency. On the newest platforms (Intel
    Nehalem / AMD with integrated memory controllers and NUMA, no shared front-
    side bus) the *global* bus lock is gone, but a split-line atomic still causes
    system-wide **cache-coherence / interconnect contention** that the receiver
    can likewise time — so the channel survives the architectural change.

## Walkthrough

Sender and receiver are unprivileged programs in two different VMs on the same
physical host. Conceptually:

```
# Sender — to transmit a '1', create contention:
for (duration of a bit-slot):
    LOCK xadd  [exotic_addr]   ; exotic_addr straddles two cache lines
                               ; -> bus lock / coherence storm

# To transmit a '0': do nothing (no bus contention).

# Receiver — sense the bus state by latency:
for (duration of a bit-slot):
    t0 = rdtsc()
    <timed UNCACHED memory access>   ; forced to go to the bus
    t1 = rdtsc()
    bit = (t1 - t0 > threshold) ? 1 : 0
```

The receiver *must* use uncached accesses so its probe actually reaches the
contended bus/interconnect rather than being absorbed by its own cache.

??? example "Reported bandwidth and platforms"
    The paper reports two regimes:

    - **Laboratory setup:** a bandwidth of **over 700 bps** with an extremely low
      error rate; a stable transmission rate of **746.8 ± 10.1 bps** is cited.
    - **Real-world cloud (Amazon EC2):** a transmission rate of **over 100 bps**,
      e.g. about **66.1 bps at 0.39% error** in one configuration; rates drop and
      error rises somewhat under hypervisor scheduling pressure.

    Two test platforms were used:

    - An older shared-memory-bus box: **Intel Core2 + Hyper-V + Windows guest
      VMs** (true front-side-bus lock).
    - A newer platform without a shared memory bus: **Intel Xeon (Nehalem) + Xen
      + Linux guest VMs** (NUMA / integrated controller, channel relies on
      coherence-interconnect contention).

    A robust communication protocol (framing, error correction) handles the
    scheduling and timing noise introduced by virtualization.

## Detection

A defender can watch for the tell-tale workload: a process issuing a high rate of
**`LOCK`ed atomics on unaligned, cache-line-crossing operands** (split locks),
or a co-resident VM whose memory latency oscillates in a structured, high-
frequency pattern. Modern CPUs expose split-lock detection (e.g. an
`#AC`/alignment-check trap on split-locked atomics) that can flag exactly this
behavior.

## Mitigation

- **Split-lock detection / bus-lock control:** trap, throttle, or kill threads
  that issue split-lock atomics (recent Intel CPUs and OS support make split
  locks faultable / rate-limited), directly removing the sender's signalling
  primitive.
- **Scheduler/placement defenses:** avoid co-residency of mutually distrusting
  tenants on the same socket; gang/minimum-run-time scheduling adds noise.
- The channel's bandwidth is already throttled by hypervisor scheduling, so
  tightening VM scheduling further degrades it.

## References

- [Whispers in the Hyper-space: High-speed Covert Channel Attacks in the Cloud (USENIX Security 2012)](https://www.usenix.org/conference/usenixsecurity12/technical-sessions/presentation/wu)
- [Whispers in the Hyper-space — paper PDF](https://www.eecis.udel.edu/~hnw/paper/HyperWhisper.pdf)
- [High-bandwidth and Reliable Covert Channel Attacks (extended journal version)](https://www.eecis.udel.edu/~hnw/paper/whisper_ton.pdf)
