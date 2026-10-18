# ScatterCache

> Werner et al. (USENIX Security 2019): a randomized skewed-associative cache that uses a keyed Index Derivation Function to map each (address, security domain) to a *different* set in every cache way, eliminating fixed cache-set congruences so attackers cannot build static eviction sets for Prime+Probe.

## Mechanism

!!! note "Why it works"
    Conflict-based cache attacks like
    Prime+Probe depend on a stable, attacker-
    discoverable mapping: in a normal set-associative cache, address bits select
    one fixed *set*, so an attacker can collect a group of addresses that all map
    to the victim's set — an **eviction set** — and detect the victim's accesses
    by contention. The whole attack rests on the invariant that two processes
    sharing an address (or the same set-index bits) collide in a *predictable*,
    *static* way.

    ScatterCache destroys that invariant in two combined steps:

    1. **Skewed associativity.** Rather than one set index shared by all ways,
       each cache way is indexed independently, so an address is "scattered"
       across the cache — there is no single physical set it belongs to.
    2. **A keyed Index Derivation Function (IDF).** The IDF takes the address
       *and* a per-security-domain key/identifier and, "for each input address,
       outputs nways indices to form the cache set." Because the mapping is
       keyed and **security-domain dependent**, the set of lines a victim and an
       attacker share is different and secret.

    The result: "it is virtually impossible to find fully overlapping cache
    sets." Two domains never agree on which physical lines an address occupies,
    so the attacker cannot enumerate a *static* eviction set, and the number of
    perceived (logical) cache sets becomes far larger than the physical cache.
    The protection is **randomized, keyed congruence** rather than partitioning —
    it removes the predictability cache attacks exploit without statically
    reserving capacity per domain.

## Walkthrough

ScatterCache is a hardware design (a microarchitectural proposal / simulation),
so you reason about it rather than run a command. The mapping, conceptually:

```text
classic set-assoc cache:
    set_index   = addr[ s+l-1 : l ]          # same index for ALL ways
    line        = cache[set_index][0..W-1]    # one fixed set  -> static eviction set

ScatterCache:
    for way in 0..W-1:
        idx[way] = IDF(key_domain, addr, way) # keyed, per-way, per-domain
    line scattered across cache[idx[0]][0], cache[idx[1]][1], ...
```

Two ways to realize the per-way scatter (from the paper): use a **separate key /
domain identifier per partition**, or use one key/identifier but make **the
position of the index bits depend on the partition (way) number**.

??? example "Why a Prime+Probe eviction set no longer transfers"
    The attacker primes a logical set it believes maps to the victim's address.
    Under a domain-dependent IDF, the attacker's domain key differs from the
    victim's, so the per-way indices `IDF(key_atk, addr, w)` and
    `IDF(key_vic, addr, w)` diverge — the primed lines and the victim's lines
    only *partially* overlap, and that overlap is unknown to the attacker. The
    deterministic contention signal needed for
    eviction-set construction
    collapses.

## Detection

Not applicable as a runtime alarm — ScatterCache is a defensive cache
microarchitecture, transparent to software. Its presence is observed only as
the *absence* of stable conflict-based channels (eviction-set–search algorithms
fail to converge on a small, reusable set).

## Mitigation

*(Residual risk / bypass.)* ScatterCache randomizes *which* lines conflict, not
*whether* contention exists, so it weakens but does not fully eliminate the
channel:

- **Probabilistic / dynamic Prime+Probe.** Follow-up work shows an attacker can
  still mount probabilistic Prime+Probe and covert channels by dynamically
  profiling partially-overlapping sets rather than building one static eviction
  set (see *Advanced profiling for probabilistic Prime+Probe ... in
  ScatterCache*). Periodic **re-keying** bounds, but does not remove, this.
- Unlike [CEASER](ceaser-randomized-cache.md), which applies one global keyed
  permutation of the set index (and [CEASER-S](ceaser-s-skewed-randomized-cache.md),
  its skewed variant), ScatterCache uses a single randomizing function whose
  encrypted output maps the address into *different sets in different
  partitions* — pushing eviction-set search cost much higher, but the security
  argument remains statistical, not absolute.

## References

- Werner, Unterluggauer, Giner, Schwarz, Gruss, Mangard. *ScatterCache:
  Thwarting Cache Attacks via Cache Set Randomization*, USENIX Security 2019,
  pp. 675–692. — <https://www.usenix.org/conference/usenixsecurity19/presentation/werner>
- PDF mirror. — <https://gruss.cc/files/scattercache.pdf>
