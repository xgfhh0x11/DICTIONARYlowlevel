# Directory Attack (non-inclusive LLC)

> On non-inclusive cache hierarchies (e.g. Skylake-X) the *coherence directory* is inclusive even when the LLC is not — so evicting a directory entry evicts a victim's line from its private cache, re-enabling cross-core Prime+Probe and Evict+Reload with no shared memory.

## Mechanism

!!! note "The directory, not the cache, is the inclusive structure"
    Conflict-based cross-core attacks like [Prime+Probe](../sidechannel/prime-probe.md)
    classically rely on an **inclusive** last-level cache: anything in a core's
    private L1/L2 must also sit in the shared LLC, so evicting it from the LLC
    forces it out of the private cache too. Non-inclusive LLCs (Intel Skylake-X
    and later server parts) break that assumption — a line can live in a core's
    private cache without an LLC copy, so LLC eviction no longer reaches it.

    Yan et al. observed that coherence still needs to *track* every cached line to
    route invalidations. That tracking lives in a **coherence directory** which
    **is** effectively inclusive: every line in any private cache has a directory
    entry. The directory is set-associative and slice-hashed, so it can be
    **conflict-evicted** just like a cache. Evicting a victim's directory entry
    forces the victim's line out of its *private* cache (a back-invalidation),
    giving the attacker the same observable eviction signal an inclusive LLC would.

The attacker therefore builds an eviction set for the **directory** (its
"extended directory" / snoop-filter ways), not the LLC, and uses it as the prime
step. Minimal assumptions: **no shared virtual memory** with the victim and **no
same-core** co-residency.

## Walkthrough

**1. Reverse the directory geometry.** Determine the number of directory ways and
the slice/set hash empirically, the same way one constructs an LLC
[eviction set](cache-eviction-set-construction.md), but tuned so eviction is
observed as a *remote private-cache* eviction rather than an LLC miss.

**2. Build a directory eviction set for the victim's target line.** A congruent
group of addresses that collide in the victim line's directory set; priming them
evicts the directory entry and back-invalidates the victim's private copy.

```text
# conceptual: confirm directory eviction reaches a remote core
prime  directory set with attacker eviction set   (core A)
signal victim to access target line               (core B, private cache)
probe  directory set                              (core A)
  -> slow ways  => victim re-inserted its entry => victim accessed target
```

**3. Run the cross-core attack.** With that primitive the paper builds:

- the **first cross-core Prime+Probe** on a non-inclusive cache, and
- a **high-bandwidth Evict+Reload** (see [Evict+Reload](../sidechannel/evict-reload.md))
  on the same hardware.

??? example "End-to-end result reported by the authors"
    ```text
    target: Intel Skylake-X server, non-inclusive LLC
    attack: cross-core Prime+Probe via coherence directory
    demo:   extracted RSA key bits during a GnuPG exponentiation
    assumptions: no shared memory with victim; attacker on a different core
    ```

!!! warning "Non-inclusive ≠ safe"
    A common assumption was that moving to non-inclusive LLCs defeats conflict-based
    cross-core attacks. This work shows the *directory* re-introduces the inclusion
    property that the attacks need, so the mitigation value of non-inclusivity is
    largely illusory.

## Detection

Like other conflict-based attacks, the priming/probing generates anomalous
private-cache and LLC miss patterns visible to `perf` hardware counters, though
the signal is on the directory rather than the LLC data array.

## Mitigation

- Randomized / encrypted indexing of the directory (analogous to CEASER for
  caches) so a found directory eviction set decays.
- Partitioning directory resources across security domains.

## References

- Mengjia Yan, Read Sprabery, Bhargava Gopireddy, Christopher W. Fletcher, Roy H. Campbell, Josep Torrellas. *Attack Directories, Not Caches: Side Channel Attacks in a Non-Inclusive World.* IEEE S&P 2019 — <https://experts.illinois.edu/en/publications/attack-directories-not-caches-side-channel-attacks-in-a-non-inclu/>
- Semantic Scholar entry — <https://www.semanticscholar.org/paper/Attack-Directories,-Not-Caches:-Side-Channel-in-a-Yan-Sprabery/e1494a7f7a27001a8dbaaa68c7e0cba1a17279b7>
