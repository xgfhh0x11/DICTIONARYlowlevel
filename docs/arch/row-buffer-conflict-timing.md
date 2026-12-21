# Row-buffer conflict timing

> Distinguishing a DRAM row-buffer hit from a row conflict by access latency, yielding a cross-CPU timing channel and a building block for DRAM addressing reverse-engineering.

## Mechanism

!!! note
    Each DRAM bank has a single **row buffer** that behaves like a one-entry
    direct-mapped cache holding the currently open row. A request to the open row
    (**row hit**) is served directly and is fast. A request to a *different* row in
    the *same* bank (**row conflict**) must first **precharge** (close) the open
    row and then **row-activate** the new one, which is significantly slower.
    Because the row buffer is shared even across cores and sockets, an attacker
    whose accesses conflict with a victim's accesses in the same bank can tell —
    from the fixed hit-vs-conflict latency gap — that the victim touched that
    bank/row. The same latency gap reveals which physical addresses map to the
    same bank, which is how DRAM addressing functions are reverse-engineered.

## Walkthrough

The attacker flushes two addresses from cache (so accesses reach DRAM) and times
the second access; a high latency indicates the two addresses are in the same
bank but different rows (a row conflict):

```c
clflush(a); clflush(b);
mfence();
*(volatile char *)a;                 // opens a's row
t0 = rdtsc();
*(volatile char *)b;                 // row hit if same row; conflict if same bank/diff row
t1 = rdtsc();
// large (t1 - t0)  => row conflict (same bank, different row)
```

The three cases are: different banks (independent, fast); same bank and same row
(row hit, fast); same bank, different rows (row conflict, slow, because each
access closes the other's row).

??? example "Reported measurements (DRAMA)"
    - From the access-time histogram, row hits occur in roughly the 180–216 cycle
      band, with row conflicts higher-latency.
    - Cross-CPU covert channel up to ~2 Mbps with no shared memory.
    - DRAM addressing functions are linear XORs of physical-address bits; typical
      row size 8 KB (64-bit bus). Recovering them also enables practical DDR4
      Rowhammer.

## Detection

Anomalous, sustained same-bank conflict timing from an unrelated process is the
observable; in practice these channels are hard to detect without dedicated
performance-counter monitoring.

## Mitigation

Closed-page memory-controller policies (precharge after each access) flatten part
of the timing difference; partitioning banks between security domains removes the
shared row buffer that the channel depends on.

## References

- [DRAMA: Exploiting DRAM Addressing for Cross-CPU Attacks (USENIX Security 2016, arXiv:1511.08756)](https://arxiv.org/pdf/1511.08756)
- [DRAMA (USENIX presentation page)](https://www.usenix.org/conference/usenixsecurity16/technical-sessions/presentation/pessl)
