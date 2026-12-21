# TruSense: Information Leakage from TrustZone

> A timing-based cache side channel from the normal world — including unprivileged user apps — that recovers secrets (e.g. a full AES-128 key) from ARM TrustZone secure-world code via shared-cache contention.

## Mechanism

!!! note "Bug class / invariant"
    ARM TrustZone enforces memory isolation between the normal world and the
    secure world, and the security invariant is that normal-world code learns
    nothing about secure-world secrets. TruSense shows that isolation is
    *spatial*, not *microarchitectural*: the last-level cache is physically
    shared across worlds for performance. When secure-world crypto accesses
    secret-dependent table entries, it evicts normal-world cache lines; a
    normal-world observer measures contention-based timing (Prime+Probe style)
    to infer which lines the secure world touched, leaking key-dependent access
    patterns. TruSense extends prior work by working even from an
    **unprivileged user application** that lacks virtual-to-physical mapping
    information, using expected channel statistics to choose probe memory.

## Walkthrough

High-level, from the INFOCOM 2018 paper (academic, defensive):

1. The normal-world attacker (kernel or unprivileged user) primes cache sets
   that map to the secure-world AES T-tables.
2. It triggers or waits for a secure-world encryption.
3. It probes the primed sets and times accesses to learn which were evicted —
   revealing secret-dependent table indices.
4. Aggregating across many encryptions, it recovers the key; the paper reports
   full AES-128 key recovery in ~3000 encryption rounds (~2.5 s) from the
   normal-world kernel.

??? example "User-mode probing trick"
    Without `pagemap`/physical addresses, the attack uses expected statistical
    properties of the channel to select memory that lands in the target cache
    sets, enabling a non-privileged app to probe.

## Detection

- Cache-contention attacks are stealthy; look for processes exhibiting
  Prime+Probe behavior: regular eviction-set traversal with high
  `cache-misses`/`LLC-load-misses` correlated to secure-world (TEE) invocations.
- On mobile/embedded, monitor abnormal frequency of TEE/SMC calls from a single
  normal-world process.

## Mitigation

- Implement secure-world crypto as constant-time / cache-oblivious (e.g.
  bit-sliced AES, no secret-indexed table lookups) so access patterns carry no
  key information.
- Where hardware allows, partition or lock cache for secure-world use, or flush
  shared cache state on world switches.
- Reduce attacker timing resolution and avoid exposing high-resolution timers to
  untrusted normal-world apps.

## References

- [TruSense: Information Leakage from TrustZone (IEEE INFOCOM 2018)](https://csis.gmu.edu/ksun/publications/trusense-infocom18.pdf)
- [IEEE Xplore record](https://ieeexplore.ieee.org/document/8486293/)
