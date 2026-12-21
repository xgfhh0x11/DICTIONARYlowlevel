# TruSpy: Cache Side-Channel Leakage from the Secure World on ARM

> The first timing-based cache side channel against ARM TrustZone: a normal-world attacker uses Prime+Probe over the shared cache to extract secure-world secrets (an AES key) without any shared memory.

## Mechanism

!!! note "Bug class / invariant"
    TrustZone strictly partitions memory between normal and secure worlds, so the
    confidentiality invariant is that normal-world code cannot read secure-world
    data. TruSpy demonstrates that the invariant fails microarchitecturally
    because cache is shared across worlds. Because memory is *not* shared between
    worlds, the more efficient Flush+Reload (which needs shared pages) is
    unavailable; TruSpy instead uses **Prime+Probe**, exploiting cache
    *contention*. The attacker fills (primes) cache sets, lets the secure world
    run AES with secret-dependent table lookups, then probes to see which sets
    were evicted — revealing key-dependent access patterns. This was the first
    work to show TrustZone secure-world secrets leaking via a timing cache
    channel.

## Walkthrough

High-level, from the IACR ePrint 2016/980 paper (academic, defensive):

1. Prime cache sets corresponding to the secure-world AES T-tables from the
   normal world.
2. Invoke the secure-world encryption service (SMC) so it performs a lookup-based
   AES round.
3. Probe the primed sets and time them to determine evictions, recovering the
   high bits of secret-dependent table indices.
4. Combine observations across many encryptions and apply standard
   cache-attack key-recovery to reconstruct the AES key.

??? example "Why Prime+Probe, not Flush+Reload"
    Flush+Reload needs a memory page shared between attacker and victim; the
    world boundary forbids that, so TruSpy relies on contention (Prime+Probe).

## Detection

- Look for normal-world processes performing repeated eviction-set priming and
  timing loops correlated with TEE/SMC invocations; elevated LLC miss counters.
- On constrained devices, flag abnormal volumes of secure-world calls from a
  single client.

## Mitigation

- Use constant-time / cache-oblivious crypto in the secure world (bit-sliced
  AES, no secret-indexed lookups) to eliminate key-dependent cache footprints.
- Flush or partition shared cache on world switches where the hardware permits;
  consider cache locking for secure-world-critical data.
- Limit high-resolution timing sources available to untrusted normal-world code.

## References

- [TruSpy: Cache Side-Channel Information Leakage from the Secure World on ARM (IACR ePrint 2016/980)](https://eprint.iacr.org/2016/980.pdf)
- [dblp record](https://dblp.org/rec/journals/iacr/ZhangSSLH16.html)
