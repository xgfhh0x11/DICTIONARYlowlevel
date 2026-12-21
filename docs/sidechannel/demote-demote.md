# Demote+Demote

> A cross-core cache side channel that uses two `cldemote` executions (a Flush+Flush analog) to detect a victim's access to a shared line without ever causing an L1/L2 miss.

## Mechanism

`cldemote` evicts a cache line from a private L1/L2 down to the shared L3/LLC. Demote+Demote (Rauscher et al., NDSS 2025) first demotes a line in shared read-only memory; the victim may then load it, pulling it back into L1; the attacker then re-executes `cldemote` and *times that second demote* (the timed operation).

!!! note
    Demoting a recently-loaded, L1-resident line takes measurably different time than demoting an already-demoted line, revealing the victim access. Because the signal depends on the victim's L1 load, attacker and victim must share a physical core (different SMT logical cores). Like Flush+Flush, Demote+Demote causes no L1/L2 misses, making it stealthy against miss-counting detectors — and it has the lowest measured runtime (185.8 cycles) of the attacks evaluated in the paper.

## Walkthrough

1. **Share.** Map a shared library page read-only with the victim.
2. **Demote.** `cldemote` the target line to L3.
3. **Let the victim run.**
4. **Time.** `cldemote` the same line again, fenced and bracketed by `rdtscp`, recording cycles.
5. **Classify.** "Victim accessed" vs "no access" against a calibrated threshold.

The paper also uses Demote+Demote to observe cross-core loads and writes and demonstrates a KASLR break.

## Detection

Hard for L1/L2-miss-based HPC detectors (no induced misses), like Flush+Flush; abnormal unprivileged `cldemote` rates are a candidate signal.

## Mitigation

Disable SMT (removes the same-physical-core requirement); restrict/penalize `cldemote` or add random latency. No vendor fix confirmed.

## References

- [A Systematic Evaluation of Novel and Existing Cache Side Channels (NDSS 2025)](https://www.ndss-symposium.org/ndss-paper/a-systematic-evaluation-of-novel-and-existing-cache-side-channels/)
- [Paper PDF (Rauscher et al.)](https://fabianrauscher.com/papers/demote.pdf)
