# DRAMA (DRAM Addressing side channel)

> Exploit the shared, per-bank DRAM row buffer to build a cross-CPU covert channel and a shared-memory-free side channel by timing row hits vs. row conflicts.

## Mechanism

!!! note "Why it works"
    Each DRAM bank has a single **row buffer** that caches the most recently
    activated row. Accessing an address whose row is already open (a *row hit*)
    is fast; accessing a different row in the same bank (a *row conflict*) forces
    a precharge + activate and is measurably slower. The row buffer is shared by
    **every CPU and core** that maps to that bank — it sits below the cache
    hierarchy, so the channel works **across physical CPUs** and **without any
    shared memory**.

    The leak/transmit/decode invariant:

    - Two addresses that map to the **same bank but different rows** alias on the
      row buffer. A sender repeatedly activates one row; a receiver times its own
      access to a different row in that bank and sees row conflicts (slow) when
      the sender is active — a covert channel — or infers the victim's access
      pattern — a side channel.
    - Building either requires knowing the **DRAM address mapping** (which
      physical-address bits select channel/rank/bank/row). DRAMA reverse-engineers
      that undocumented mapping by timing pairs of physical addresses to find
      same-bank conflict sets (see
      [DRAM bank/row addressing reverse-engineering](../arch/dram-bank-row-addressing-reverse-engineering.md)).

## Walkthrough

The core primitive is a row-conflict timer. Given two physical addresses, repeated
alternating access is slow if they share a bank/different rows:

```c
// Conceptual: classify an address pair as same-bank-different-row
static inline uint64_t conflict_time(volatile char *a, volatile char *b) {
    uint64_t t0 = rdtscp();
    *a; *b; *a; *b;          // alternate -> forces activate if different rows
    clflush((void*)a); clflush((void*)b);  // keep them out of cache
    return rdtscp() - t0;
}
// High latency  => same bank, different rows (a conflict set member)
// Low  latency  => different bank (parallel) or same row
```

Sweeping many physical addresses (resolved via
[/proc/PID/pagemap](../kernel/proc-pid-pagemap-physical-address-leak.md) or
huge pages) clusters them into banks; the differing address bits reveal the
addressing functions. A cross-CPU covert channel then modulates row activations.

??? example "Expected timing separation (conceptual)"
    ```text
    same-bank/diff-row (conflict):  ~330 cycles
    different bank (no conflict):   ~230 cycles
    threshold chosen at the valley between the two peaks
    ```

## Mitigation

- The mapping is hardware-defined and cannot be disabled, but partitioning
  DRAM banks between tenants (bank-aware allocation) limits cross-tenant aliasing.
- Coarsening or removing high-resolution timers in sandboxes reduces resolution.

## References

- [DRAMA: Exploiting DRAM Addressing for Cross-CPU Attacks (USENIX Security 2016)](https://www.usenix.org/conference/usenixsecurity16/technical-sessions/presentation/pessl)
- [DRAMA paper PDF (arXiv 1511.08756)](https://arxiv.org/pdf/1511.08756)
- [isec-tugraz/drama reference code](https://github.com/isec-tugraz/drama)
