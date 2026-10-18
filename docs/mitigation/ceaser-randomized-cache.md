# CEASER randomized cache

> Encrypt the line-address-to-set mapping of the last-level cache and periodically re-key, so the attacker's eviction set goes stale before it can be built — defeating conflict-based cache attacks like Prime+Probe.

## Mechanism

!!! note "Why it works"
    Conflict-based LLC attacks (Prime+Probe, Evict+Reload) all need an **eviction
    set**: a group of lines that map to the *same* cache set as the victim line.
    Conventional caches index by a fixed hash of the physical line-address (PLA),
    so an attacker can deterministically find lines that collide — building the
    eviction set is straightforward.

    CEASER indexes the cache on an **encrypted address space**. A **Low-Latency
    Block Cipher (LLBC)** — a 4-stage Feistel network doing encrypt/decrypt within
    ~2 cycles, ~10 bytes of key — maps the b-bit PLA to a b-bit **Encrypted
    Line-Address (ELA)** used to index the cache. The cipher's avalanche effect
    scatters spatially-correlated lines into unrelated sets, so PLA-based reasoning
    no longer predicts conflicts.

    - Encryption-only is the base design (**CEASE**).
    - **CEASER = CEASE + Remapping:** periodically change the key and gradually
      remap lines from old to new key. This bounds the window during which any
      fixed line→set mapping holds. Analysis shows remapping **~1 line per 100
      cache accesses (a 1% remap rate)** keeps eviction sets stale enough to
      tolerate **100+ years** of attack, at ~1.1% slowdown, <24 bytes of added
      storage, and no OS support.

    Invariant: *the attacker must build an eviction set faster than the cache
    re-randomizes the mapping* — CEASER makes that impossible by re-keying within
    the build time.

## Walkthrough

CEASER is a microarchitectural cache design, not a software knob; conceptually:

```text
Indexing path (per LLC access):
    PLA  --LLBC encrypt (key K)-->  ELA  -->  set = ELA[index bits]
    (decrypt on fill/writeback to recover PLA for tag/coherence)

Remapping (rekey) loop:
    every ~100 accesses:
        migrate one line from mapping(K_old) to mapping(K_new)
    when the whole cache is remapped:
        K_old <- K_new ;  pick fresh K_new
```

Effect on an attacker building an eviction set:

```text
1. Attacker probes addresses to find lines colliding in a target set.
2. The set membership depends on the current key K.
3. Before enough colliding lines are confirmed, the rekey/remap has
   shuffled the mapping -> the partially-built eviction set is invalid.
=> Prime+Probe cannot maintain a stable eviction set; the channel collapses.
```

!!! warning "Single-key skew is the weak point"
    CEASER's single encrypted mapping was later shown to be attackable by faster
    eviction-set algorithms; the follow-up **CEASER-S (Skewed CEASER, ISCA 2019)**
    partitions the cache into skews so a line maps to different sets per partition,
    hardening it further. CEASER targets conflict-based attacks only — it does not
    stop flush-based (Flush+Reload) channels on shared memory.

## Mitigation

(*Residual risk / bypass.*) Improved eviction-set construction reduced the safe
remap period for plain CEASER, motivating CEASER-S; shared-memory flush attacks
and occupancy/contention channels are out of scope and need other defenses
(cache partitioning such as [CAT](intel-cache-allocation-technology.md)).

## References

- Qureshi. *CEASER: Mitigating Conflict-Based Cache Attacks via Encrypted-Address
  and Remapping.* MICRO 2018. —
  <https://fast.cc.gatech.edu/papers/MICRO_2018_2.pdf>
- IEEE Xplore. *CEASER (MICRO 2018), DOI 10.1109/MICRO.2018.00068.* —
  <https://ieeexplore.ieee.org/document/8574585/>
