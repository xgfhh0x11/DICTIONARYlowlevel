# Load+Reload

> Load+Reload is a cache side-channel measurement primitive that exploits AMD's L1D cache way predictor to obtain stealthy, high-accuracy memory-access traces of a victim on the same physical core, without invalidating cache lines and without requiring shared memory.

## Mechanism
!!! note "Why it works"
    AMD processors from 2011–2019 use a *way predictor* in the L1 data cache to reduce power consumption: before performing a full tag comparison across all cache ways, the CPU consults a small predictor structure to guess which way holds the requested address, activating only that way. The predictor state is updated on every cache access and is shared among threads on the same physical core. When the victim accesses an address, the predictor state for that address changes. An attacker running on the same core can detect this state change by repeatedly loading the same address and observing a timing difference: a *predictor hit* (attacker and victim accessed addresses that map to the same predictor entry) produces a measurably different latency than a miss. Unlike Flush+Reload, the attacker never flushes or evicts the target cache line; the data remains in cache throughout, making Load+Reload particularly stealthy (the victim's cache performance is unaffected).

## Walkthrough

The following describes the Load+Reload primitive as introduced by Lipp et al. in "Take A Way" (AsiaCCS 2020):

**Step 1 — Establish a baseline**

The attacker repeatedly loads the monitored address and records timing across multiple iterations to establish the baseline predictor latency for that address.

```c
// Attacker: time repeated loads to the monitored address
uint64_t t0 = rdtsc();
volatile uint8_t v = *(uint8_t *)monitor_addr;
uint64_t baseline = rdtsc() - t0;
```

**Step 2 — Yield to victim**

The attacker momentarily yields CPU time (or uses a scheduler co-location trick) to allow the victim thread to execute on the same physical core.

```c
// Attacker yields; victim runs on the same physical core
sched_yield();  // or spin-wait for a known victim operation window
```

**Step 3 — Re-measure**

After the victim has had opportunity to execute, the attacker reloads the same address and measures the timing again.

```c
uint64_t t1 = rdtsc();
volatile uint8_t v2 = *(uint8_t *)monitor_addr;
uint64_t remeasure = rdtsc() - t1;
```

**Step 4 — Infer victim access**

A timing difference between `baseline` and `remeasure` indicates that the victim accessed a memory address that collided in the way predictor with `monitor_addr`. The attacker correlates this to reconstruct the victim's memory access pattern.

```
??? Illustrative timing output:
  Iteration 1 (no victim access):  baseline  = 48 cycles
  Iteration 2 (victim accessed):   remeasure = 61 cycles  -> collision detected
  Iteration 3 (no victim access):  remeasure = 48 cycles  -> no collision
```

!!! warning "Distinguishing from Collide+Probe"
    Load+Reload requires that the attacker and victim share a physical mapping of the monitored address (i.e., shared memory). The companion primitive *Collide+Probe* (from the same paper) does not require shared memory: it relies only on virtual-address-based collisions in the way predictor, making it applicable across complete process isolation boundaries. Both primitives are described in the same "Take A Way" paper.

!!! warning "Stealthiness"
    Because no `clflush` is issued, the monitored cache line is never evicted. Hardware performance-counter-based defenses designed to detect unusual eviction rates may not flag Load+Reload activity.

## Detection

- **Hardware performance counters**: Monitor L1D cache events and way-predictor-related counters (where exposed) for anomalous inter-thread patterns on hyperthreaded cores.
- **SMT co-residency monitoring**: Detect unexpected co-scheduling of attacker and victim threads on the same physical core; operating-system-level CPU affinity and core partitioning can reduce exposure.
- **Statistical anomaly detection**: Repeated, fine-grained timing loops by an unprivileged process can be flagged by kernel-level monitoring agents, though distinguishing benign high-frequency loads from attack loops is non-trivial.

## Mitigation

- **Disable simultaneous multithreading (SMT/HyperThreading)**: Load+Reload requires the attacker and victim to share a physical core; disabling SMT eliminates the same-core co-residency requirement.
- **Core partitioning / CPU pinning**: Schedule security-sensitive workloads on dedicated physical cores isolated from untrusted processes.
- **AMD microcode / firmware updates**: AMD acknowledged the way-predictor research and issued guidance; check vendor advisories for specific microcode updates addressing predictor-based side channels.
- **Way-predictor hardening**: Future microarchitecture designs can partition the way predictor state between SMT threads (analogous to hyperthreading-aware cache partitioning).
- **Constant-time programming**: Cryptographic code should avoid data-dependent memory access patterns so that even an accurate trace of accesses reveals no secret-correlated information.

## References

- [Lipp et al., "Take A Way: Exploring the Security Implications of AMD's Cache Way Predictors", AsiaCCS 2020 (PDF)](https://mlq.me/download/takeaway.pdf)
- [ACM DL: Take A Way (doi:10.1145/3320269.3384746)](https://dl.acm.org/doi/10.1145/3320269.3384746)
- See also: [Collide+Probe](collide-probe.md), [AMD L1D Way Predictor Reverse Engineering](../arch/amd-l1d-way-predictor-reverse-engineering.md), [Flush+Reload](flush-reload.md)
