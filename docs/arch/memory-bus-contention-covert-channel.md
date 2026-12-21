# Memory-bus contention covert channel

> Two non-cooperating tenants signal across cores by toggling global memory-bus contention with atomic operations that span a cache line (the `LOCK` prefix bus lock).

## Mechanism

!!! note
    On x86, an atomic read-modify-write whose operand spans two cache lines cannot
    be satisfied by a single cache-line lock, so the processor falls back to
    asserting a global **bus lock**: it stalls memory traffic from *all* other
    cores until the atomic completes. This contention is a shared, observable
    resource that crosses core and even socket boundaries without any shared
    memory. A sender encodes bits by generating bus locks (slow-down = 1) or
    staying quiet (no slow-down = 0); a receiver continuously times its own memory
    accesses and reads the bit from whether its latency spiked.

The channel needs no shared address space, no shared cache set, and survives core
migration — it rides the system-wide bus/interconnect. Wu, Xu, and Wang
("Whispers in the Hyper-Space") demonstrated a bus-contention covert channel using
atomic operations to lock the memory bus, reporting a raw capacity around
13.5 KB/s at ~0.75% error on Amazon EC2. The split-lock variant (atomic crossing a
cache line) is the modern, high-contention trigger.

## Walkthrough

Sender: force a split-lock atomic to assert the bus lock. Allocate a buffer and
place a `lock`-prefixed atomic so its operand straddles a 64-byte cache-line
boundary:

```c
// Place an 8-byte atomic so it crosses a cache line -> bus lock (split lock)
char *buf = aligned_alloc(4096, 4096);
uint64_t *split = (uint64_t *)(buf + 64 - 4);  // 4 bytes in each of two lines
for (;;) {
    if (send_bit_is_1())
        for (int i = 0; i < N; i++)
            __sync_fetch_and_add(split, 1);     // emits LOCK; bus is locked
    else
        nanosleep(&quiet, NULL);                // idle window encodes 0
    wait_slot_boundary();
}
```

Receiver: time a fixed batch of ordinary memory accesses each slot; a latency
spike means the sender held the bus.

```c
uint64_t t0 = rdtscp();
for (int i = 0; i < N; i++) victim_access(work);   // ordinary loads
uint64_t dt = rdtscp() - t0;
int bit = (dt > THRESHOLD) ? 1 : 0;                // contention -> 1
```

Expected behaviour: receiver-measured latency clusters into two bands; the high
band aligns with the sender's bus-locking slots, yielding a reliable serial bit
stream across cores.

## Detection

Split-lock / bus-lock events are countable: modern Intel CPUs expose them and the
OS can trap them (Linux `split_lock_detect`). A sustained stream of bus locks from
an unprivileged process is anomalous and visible via performance counters.

## Mitigation

- Enable split-lock detection (`split_lock_detect=fatal` / `warn` on Linux) to
  trap or kill processes that issue cache-line-spanning atomics.
- Bus-lock rate limiting / VM-exit on bus lock (hypervisor `bus-lock` controls)
  throttles the channel for cloud tenants.

## References

- [Whispers in the Hyper-space: bus-contention covert channels (referenced in DRAMA, arXiv:1511.08756)](https://arxiv.org/pdf/1511.08756)
- [Understanding Contention-Based Channels and Using Them for Defense (HPCA)](https://spark.ece.utexas.edu/pubs/HPCA-15-contention.pdf)
- [Handling Split-Locked Access (Project ACRN)](https://projectacrn.github.io/latest/developer-guides/hld/hld-splitlock.html)
