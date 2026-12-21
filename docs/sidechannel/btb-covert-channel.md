# BTB Covert Channel

> Build a covert channel between two processes (or across SMT cores) by creating and detecting **Branch Target Buffer** collisions — one process encodes bits as branch presence, the other reads them as misprediction timing.

## Mechanism

!!! note
    The **Branch Target Buffer (BTB)** caches the predicted targets of recently
    executed branches, indexed by (a subset of) the branch's virtual address.
    It is a finite, set-associative structure **shared** between processes
    time-sharing a core and between SMT siblings. The invariant: if two branches
    from different processes map to the **same BTB set/way**, executing one
    **evicts** the other's entry. A receiver that has populated the BTB with its
    own branches can tell whether a colliding entry was evicted by **timing its
    own branch** — an evicted entry mispredicts and runs slowly, a surviving
    entry predicts correctly and runs fast. A sender modulates this: to send a
    `1`, it executes branches that collide with (and evict) the receiver's
    monitored entries; to send a `0`, it stays quiet. This is the
    transmit/receive primitive underlying BTB-based ASLR breaks (Jump-over-ASLR)
    and a building block for Spectre-v2 mistraining.

## Walkthrough

1. **Reverse the BTB indexing (optional but stronger).** Determine which
   address bits select the BTB set so sender and receiver can deliberately
   collide (the original work uses knowledge of the BTB hash).

2. **Receiver primes + probes** a set of branches and times them:

```c
// Receiver: time a monitored branch; slow == evicted by the sender (bit 1).
static inline uint64_t time_branch(void (*target)(void)) {
    uint64_t a = rdtscp_serialize();
    target();                         // taken branch into 'target'
    uint64_t b = rdtscp_serialize();
    return b - a;                     // > threshold => mispredict => evicted
}
```

3. **Sender encodes bits** by executing colliding branches (evict = 1) or
   idling (no eviction = 0) during each symbol window. The receiver thresholds
   its branch timing to recover the bit stream.

??? example "Expected behavior"
    ```
    Structure:  Branch Target Buffer (set-associative, addr-indexed, shared)
    Primitive:  collision/eviction detected by branch-misprediction timing
    Channel:    cross-process / cross-SMT covert channel
    Related:    Jump-over-ASLR (BTB collisions to derandomize), Spectre-v2
                BTB mistraining
    ```

## Detection

Performance-counter anomalies in branch mispredictions; detecting tight
loops of address-aligned branches. Generally hard to spot in practice.

## Mitigation

Flush/partition the BTB across context switches and privilege transitions
(IBPB-style barriers); disable SMT for sensitive code; ASLR with larger entropy
plus BTB isolation; randomize BTB indexing. The same hygiene that blocks
Spectre-v2 BTB mistraining blocks this channel.

## References

- [Covert Channels Through Branch Predictors: A Feasibility Study (Evtyushkin & Ponomarev, HASP 2015)](https://dl.acm.org/doi/10.1145/2768566.2768571)
- [Jump Over ASLR: Attacking Branch Predictors to Bypass ASLR (MICRO 2016)](https://www.cs.wm.edu/~dmitry/publications/)
