# Collide+Probe

> An AMD-specific attack ("Take A Way") that abuses the reverse-engineered L1D way-predictor µTag hash to monitor a victim's memory accesses without shared memory or known physical addresses.

## Mechanism

AMD CPUs (Bulldozer through Zen, ~2011–2019) use an L1D *way predictor* that derives a µTag from a hash of virtual-address bits to predict which cache way holds a line, saving power and latency. The "Take A Way" paper (Lipp et al., 2020) reverse-engineered this undocumented hash.

!!! note
    Two different virtual addresses that hash to the **same µTag within the same set** collide in the predictor: accessing one makes the way predictor mispredict/evict the other, producing a measurable latency penalty. Collide+Probe uses these µTag collisions to detect victim accesses — needing neither shared memory nor physical addresses. The cache set is selected by virtual-address bits 6–11. (The companion Load+Reload variant uses shared physical memory for stealthier per-access traces on the same core.)

## Walkthrough

1. **Derive the hash.** Reverse-engineer the µTag function so you can compute, for any target address, a colliding virtual address.
2. **Set predictor state.** Access the colliding attacker address to train the way predictor.
3. **Let the victim run.**
4. **Probe.** Re-access the attacker address and time it with `rdtsc`. A latency above the hit threshold means the victim accessed an address sharing that µTag — revealing its access pattern at set/µTag granularity.

Demonstrated to leak across processes, build covert channels, help break ASLR, and recover key-dependent access patterns.

## Detection

Hard from the victim side; performance-counter monitoring for abnormal way-predictor mispredictions is a possible signal where such counters exist.

## Mitigation

AMD recommended side-channel-resistant code and latest patches; the paper discusses keying/randomizing the predictor input and access-pattern hardening, and later AMD CPUs changed the predictor behavior.

## References

- [Take A Way: Exploring the Security Implications of AMD's Cache Way Predictors](https://mlq.me/download/takeaway.pdf)
