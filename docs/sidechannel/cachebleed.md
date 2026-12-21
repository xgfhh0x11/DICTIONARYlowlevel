# CacheBleed

> A timing attack that exploits **cache-bank conflicts** (sub-cache-line granularity) to break OpenSSL's "constant-time" scatter-gather RSA, recovering the private key — defeating a defense that only equalized cache-*line* accesses.

## Mechanism

!!! note
    Constant-time crypto defenses against cache attacks ensure secret-dependent
    data never changes *which cache line* is accessed — the **scatter-gather**
    technique interleaves table entries so every secret value touches the same
    set of lines. CacheBleed shows that's insufficient: on microarchitectures
    like Sandy Bridge, the L1 data cache is split into **cache banks**, and two
    loads that hit the **same bank in the same cycle** serialize (a *bank
    conflict*), adding latency. The invariant: scatter-gather has no
    secret-dependent *line* accesses, but it **does** have secret-dependent
    *offset-within-line* accesses — and the offset selects the **bank**. By
    issuing loads that conflict with specific banks and timing them, the
    attacker learns which **bank** (i.e. which low-order address bits) the
    victim accessed, recovering the secret-dependent offsets — and thus the RSA
    exponent — even though every access used the "same" cache line.

## Walkthrough

The attacker runs on a sibling hyperthread sharing the L1 cache with the victim
RSA process and repeatedly triggers victim decryptions.

1. **Generate bank contention.** Hammer loads to a chosen bank while the victim
   computes; measure how long your loads take:

```c
// Repeatedly load addresses that map to a target L1 cache bank and time them.
// Concurrent victim loads to the SAME bank cause conflicts => extra latency.
static inline uint64_t probe_bank(char *addr_in_bank, int reps) {
    uint64_t t0 = rdtscp_serialize();
    for (int i = 0; i < reps; i++)
        asm volatile("mov (%0), %%eax\n" :: "r"(addr_in_bank) : "eax");
    uint64_t t1 = rdtscp_serialize();
    return t1 - t0;                 // higher => victim used this bank
}
```

2. **Correlate per bank with the victim's exponentiation** windows; the bank
   usage pattern reveals the secret-dependent offsets in scatter-gather.

3. **Reconstruct the key** from the recovered offset/bank sequence over many
   decryptions.

??? example "Expected results (Yarom, Genkin, Heninger)"
    ```
    Target:    OpenSSL 1.0.2f scatter-gather constant-time RSA
    Flaw:      secret-dependent cache-BANK (not line) access
    uarch:     Sandy Bridge (tested Intel Xeon E5-2430)
    Result:    full 4096-bit RSA key after observing ~16,000 decryptions
    Sharing:   attacker on sibling hyperthread sharing L1D
    ```

## Detection

Monitor for a sibling thread issuing pathological bank-conflicting load
patterns; performance counters on L1 bank conflicts / load latency anomalies.

## Mitigation

OpenSSL's fix removed sub-line secret-dependent access (constant-time exponent
windows independent of bank); disable SMT for sensitive crypto; avoid
co-residency with untrusted tenants; data-independent (bankless) table access.

## References

- [CacheBleed: A Timing Attack on OpenSSL Constant-Time RSA (CHES 2016, IACR ePrint 2016/224)](https://eprint.iacr.org/2016/224)
