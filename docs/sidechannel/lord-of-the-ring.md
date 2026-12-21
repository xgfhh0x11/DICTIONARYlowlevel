# Lord of the Ring(s)

> The first practical side-channel attacks exploiting contention on Intel's on-chip ring interconnect, enabling a cross-core covert channel exceeding 4 Mbps and practical extraction of cryptographic key bits from RSA and EdDSA implementations—all without shared memory.

## Mechanism
!!! note "Why it works"
    Intel's multi-core processors connect cores, last-level cache (LLC) slices, system agent, and I/O hub via a *ring interconnect*: a bidirectional, circular shared bus. Each core and LLC slice connects to the ring at a *ring stop*. When a core issues a memory request to an LLC slice on a different ring segment, the request travels around the ring, passing through intermediate ring stops. This traversal introduces latency that scales with the number of hops and the amount of competing traffic at each stop. Because the ring is shared among all cores, an attacker running on one core can observe variations in its own ring access latency that are caused by the victim's ring traffic on another core—creating a side channel. Paccagnella, Luo, and Fletcher (USENIX Security 2021) reverse-engineered the ring's undocumented protocols, resolved the noise inherent in ring contention, and demonstrated that the resulting signal is sufficient for practical attacks.

## Walkthrough

**Step 1 — Ring topology reverse engineering**

The attacker first maps which LLC slice corresponds to each physical address (using known cache-slice selection techniques) and confirms that the ring is linear, with traffic between non-adjacent ring stops traversing intermediate stops.

```c
// Measure load latency from core C to LLC slice S across multiple configs
// to infer ring topology and stop placement
for (int s = 0; s < NUM_SLICES; s++) {
    uint64_t lat = time_load_to_slice(attacker_core, s);
    printf("Core %d -> Slice %d: %lu cycles\n", attacker_core, s, lat);
}
```

**Step 2 — Contention monitoring**

The attacker issues repeated loads to an address mapping to a distant LLC slice, timing each round trip. When the victim simultaneously issues ring traffic (e.g., LLC accesses from another core), contention at intermediate ring stops inflates the attacker's measured latency.

```c
// Attacker: repeatedly time an LLC load to detect ring contention
while (1) {
    uint64_t t0 = rdtsc();
    asm volatile("mov (%0), %%eax" :: "r"(probe_addr) : "eax", "memory");
    uint64_t delta = rdtsc() - t0;
    if (delta > CONTENTION_THRESHOLD)
        log_event(timestamp, delta);  // victim ring activity detected
}
```

**Step 3 — Covert channel construction**

Sender and receiver agree on timing windows. The sender modulates ring traffic (high vs. low) to encode bits; the receiver observes its own load latencies to decode them.

```
??? Covert channel throughput (from paper):
  Single-thread cross-core channel: > 4 Mbps
  (Largest reported for a cross-core channel without shared memory at time of publication)
```

**Step 4 — Cryptographic key extraction**

Ring contention correlates with the victim's LLC access pattern during cryptographic operations. The attacker trains a classifier on contention traces to distinguish secret-dependent code paths.

```
Victim: EdDSA signing with secret scalar bits b0 b1 b2 ...
Attacker trace: [HIGH, LOW, HIGH, HIGH, LOW, ...]
Classified bits: [1,    0,   1,    1,   0, ...]   <- recovered key bits
```

!!! warning "No shared memory required"
    Unlike Flush+Reload or Prime+Probe, ring interconnect attacks require no shared memory and no cache eviction. Attacker and victim need only co-reside on the same processor package.

!!! warning "Signal noise"
    Raw ring contention signals are noisy and have coarse spatial granularity. Practical attacks require statistical filtering, careful timing, and (for key extraction) machine-learning classifiers to achieve reliable bit recovery.

## Detection

- **Hardware performance counters**: Intel provides some ring-related events (e.g., `UNC_CHA_RING_*` uncore counters on server processors). Anomalous ring utilization patterns from unprivileged processes may indicate active probing, though these counters are not always accessible without root.
- **Timing anomaly detection**: Unusually regular, high-frequency LLC access patterns from a single thread (consistent with ring probing loops) may be flagged by kernel-level security monitors.
- **Process isolation**: Monitor for unexpected cross-core process co-location, particularly when sensitive cryptographic processes share a package with untrusted code.

## Mitigation

- **Ring traffic isolation**: Partition the processor so that sensitive workloads and untrusted code do not share the same ring package (physical machine isolation or VM pinning to separate packages).
- **Constant-time cryptography**: Cryptographic implementations with data-independent memory access patterns prevent key leakage via any cache or ring side channel, regardless of the attacker's observation capability.
- **LLC slice partitioning (Intel CAT)**: Cache Allocation Technology can limit which LLC slices a process accesses, reducing its ring footprint and making contention-based observation harder.
- **Disable or bound hyperthreading / co-scheduling**: While ring attacks are cross-core (not same-core), reducing scheduling co-location between untrusted and sensitive workloads on the same package reduces risk.
- **Hardware countermeasures**: Future interconnect designs can add randomization to ring arbitration or add per-domain ring traffic isolation; the paper disclosed findings to Intel.

## References

- [Paccagnella, Luo, Fletcher, "Lord of the Ring(s): Side Channel Attacks on the CPU On-Chip Ring Interconnect Are Practical", USENIX Security 2021](https://www.usenix.org/conference/usenixsecurity21/presentation/paccagnella)
- [arXiv preprint: 2103.03443](https://arxiv.org/abs/2103.03443)
- [Source code: github.com/FPSG-UIUC/lotr](https://github.com/FPSG-UIUC/lotr)
- See also: [Ring Interconnect Contention](../arch/ring-interconnect-contention.md), [Cache Slice Selection Reverse Engineering](../arch/cache-slice-selection-reverse-engineering.md)
