# Inclusive LLC Cross-Core Eviction

> Abuse the *inclusion* property of Intel's last-level cache: evicting a line from the shared LLC forces its eviction from another core's private L1/L2 too — giving a cross-core eviction primitive for Prime+Probe and Evict+Reload without shared memory.

## Mechanism

!!! note "Inclusion makes the shared LLC a lever on private caches"
    On traditional Intel CPUs the LLC is **inclusive**: every line present in any
    core's private L1/L2 must also be present in the shared LLC. The direct
    consequence is that when a line is **evicted from the LLC**, the cache
    coherence logic must also evict it from *all* cores' private caches to
    maintain inclusion. So an attacker on **core X** who evicts an address from
    the LLC thereby evicts it from **core Y's** L1/L2 as well.

    This gives a cross-core side channel even when cores share nothing but the
    LLC. To evict a victim line the attacker builds an **eviction set** — enough
    addresses mapping to the same LLC set/slice to overflow its associativity —
    and accesses it (Prime). The victim's later access then misses and is slow
    (Probe), revealing the victim touched that set. Unlike Flush+Reload, this needs
    **no shared memory** and no `clflush`.

It is the cross-core foundation under [Prime+Probe](set-associative-cache-eviction.md)
and depends on [eviction-set construction](cache-eviction-set-construction.md) and
often [cache slice-selection reverse engineering](cache-slice-selection-reverse-engineering.md).

## Walkthrough

**1. Build an LLC eviction set for the target set/slice.** Find addresses that
collide in the same LLC set (and slice on sliced LLCs).

```text
eviction_set = addresses congruent in LLC set S (and slice)
size >= LLC associativity   (so priming overflows the set)
```

**2. Prime.** From the attacker core, access the eviction set to fill set S,
displacing any victim line in S from the LLC — and, by inclusion, from the
victim core's private caches.

```c
for (a in eviction_set) load(a);   // prime set S, evict victim line cross-core
```

**3. Probe.** After the victim runs, time re-accessing the eviction set; a slow
access means the victim brought its line back into S (an access occurred).

```c
t0 = rdtsc(); for (a in eviction_set) load(a); t = rdtsc()-t0;
// t high  -> victim accessed an address in S
```

??? example "Why cross-core works here"
    ```text
    attacker (core X) evicts addr from LLC
    inclusion  -> addr also evicted from victim core Y's L1/L2
    victim (core Y) re-accesses addr -> LLC miss -> observable latency
    ```

!!! warning "Non-inclusive caches change the game"
    Newer server microarchitectures (e.g. Skylake-SP onward) use **non-inclusive**
    LLCs, where LLC eviction does *not* guarantee private-cache eviction. There the
    attacker must instead target the snoop filter / coherence **directory** (see
    [Directory Attack](directory-attack.md)).

## Mitigation

- **Non-inclusive / directory-based** LLCs blunt the basic inclusion primitive.
- **Cache partitioning** (Intel CAT) or **page coloring** ([cache-coloring](cache-coloring.md))
  to isolate security domains in the LLC.
- Constant-time code so victim cache footprints are secret-independent.

## References

- Liu, Yarom, Ge, Heiser, Lee. *Last-Level Cache Side-Channel Attacks are Practical.* IEEE S&P 2015 — <https://dl.acm.org/doi/10.1109/SP.2015.43>
- Gruss et al. *Software-based Microarchitectural Attacks* (survey) — <https://arxiv.org/pdf/1706.05973>
