# Prime+Count: Novel Cross-world Covert Channels on ARM TrustZone

> A cross-world covert channel where a trojan in the ARM TrustZone secure world signals to a normal-world process by modulating the *count* of occupied lines in the world-shared cache, trading per-set timing for a coarser, noise-resistant occupancy measurement.

## Mechanism

ARM TrustZone splits execution into a *secure world* (trusted OS / trustlets) and a *normal world* (rich OS), with hardware enforcing isolation of memory and peripherals. However, both worlds typically **share the same physical cache hierarchy** (e.g., the last-level cache). Cache state is therefore a side resource that crosses the world boundary even though architectural data does not.

!!! note
    The boundary breached is **TrustZone world isolation as a confidentiality barrier**. A classic PRIME+PROBE channel would have the normal-world receiver prime cache sets, let the secure-world sender evict some, then *time each set* to detect eviction. On TrustZone this is noisy: the pseudo-random cache replacement policy and the cache perturbation caused by **world switching** corrupt per-set timing. Prime+Count's insight is that you do not need per-set resolution — you only need to know **how many sets/lines were occupied by the other world**. Counting occupancy is far more stable than measuring individual set timings, so the covert channel survives the noise that defeats naive Prime+Probe across the world boundary.

## Walkthrough

High-level reproduction following the public ACSAC 2018 paper and released code:

1. **Threat model.** A malicious component already runs in the *secure world* (the sender/trojan); a cooperating *normal-world* process is the receiver. The goal is a covert channel that exfiltrates secure-world data despite TrustZone isolation — not breaking into the secure world.
2. **Prime.** The receiver fills a chosen cache region from the normal world.
3. **Encode by occupancy (sender).** The secure-world trojan touches a controlled *number* of cache lines to transmit a symbol — more lines occupied encodes one value, fewer another.

    ```text
    # secure world (sender) encoding bit b
    occupy_lines( b ? HIGH_COUNT : LOW_COUNT )
    ```

4. **Count (receiver).** Back in the normal world, the receiver accesses its primed region and **counts how many of its lines were evicted** (a hit/miss count), rather than timing each set individually.

    ```text
    # normal world (receiver) decoding
    evicted = count_missed_lines(primed_region)
    bit = (evicted > THRESHOLD) ? 1 : 0
    ```

5. **Scenarios.** The paper builds the channel in both a **single-core** setting (sender/receiver time-share a core via scheduling/world switches) and a **cross-core** setting (independent cores communicating through the shared coherent LLC), achieving a usable covert-channel bandwidth in each.

??? example "Covert channel vs. side channel"
    Prime+Count is a *covert* channel: both ends cooperate. It is significant because it shows TrustZone's shared cache can be a robust cross-world communication medium, undermining the assumption that a compromised trustlet cannot quietly leak to the untrusted OS.

## Detection

- **Anomalous cross-world cache contention.** Monitoring cache-miss / eviction-rate performance counters in the normal world for periodic, structured patterns correlated with secure-world activity can surface the channel.
- **World-switch frequency anomalies** (SMC call rates) accompanying tight prime/count loops are a heuristic indicator on single-core variants.
- **Behavioral attestation of trustlets:** unexpected cache-touching loops inside a trusted application with no functional reason are suspicious.

## Mitigation

- **Cache partitioning between worlds.** Statically or dynamically partitioning the shared cache (an ARM analogue of Intel CAT, or way-based locking) so the worlds do not share lines removes the shared medium.
- **Cache flush/scrub on world switch.** Flushing or randomizing shared cache state across the secure/normal boundary destroys the occupancy signal, at a performance cost.
- **World-aware cache management** in the secure monitor so secure-world cache footprint is not observable from the normal world.
- **Minimize trusted code / strong trustlet vetting** reduces the chance of a secure-world trojan existing in the first place.

## References

- [Prime+Count (ACSAC 2018) — PDF](https://zzm7000.github.io/publication/prime+count-acsac18.pdf)
- [ACM DL — Prime+Count: Novel Cross-world Covert Channels on ARM TrustZone](https://dl.acm.org/doi/10.1145/3274694.3274704)
- [Reference implementation (sefcom/prime-count)](https://github.com/sefcom/prime-count)
