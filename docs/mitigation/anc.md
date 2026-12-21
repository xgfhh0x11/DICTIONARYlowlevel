# AnC (ASLR-Cache EVICT+TIME MMU attack)

> Derandomize ASLR from JavaScript by timing the MMU's page-table walk: the cache sets touched by the PTE accesses reveal the page-table offset bits of a victim virtual address.

## Mechanism

!!! note "Why it works"
    Every virtual-to-physical translation that misses the TLB forces the hardware
    **MMU to walk the page tables** — four memory accesses on x86_64, one per
    paging level (PML4, PDPT, PD, PT). Those page-table pages are ordinary memory,
    so the walk's loads **land in the shared last-level cache (LLC)**.

    Crucially, *which* cache set each PTE access maps to is a function of the
    **offset within its page table**, and that offset is exactly a slice of the
    virtual address being translated (9 bits per level). So if an attacker can
    tell which cache sets the MMU touched during a translation, they learn 9 bits
    of the address per level — i.e. the very bits ASLR randomizes.

    AnC is an **EVICT+TIME** cache attack on this walk: prime/evict candidate
    cache sets, trigger the victim translation, and time it; a slowdown reveals
    that the walk used the evicted set. Because it relies only on basic memory
    accesses and timing, it needs **no special instructions or software
    features** — it runs in **JavaScript**, defeating ASLR in the browser. VUSec
    reported breaking code and heap ASLR in Firefox and Chrome on Linux with
    **28 bits of entropy in ~150 seconds** (and demoed "ASLR gone in 25 seconds").
    The invariant broken: *ASLR assumes address bits are secret, but the MMU
    leaks the page-table-offset bits through the cache.*

## Walkthrough

AnC is a microarchitectural attack; the workflow:

```text
1. Allocate a large buffer and build LLC eviction sets (groups of lines that
   map to the same cache set) — done with pointer-chasing + timing, no clflush.

2. Repeatedly dereference a target pointer to force MMU page-table walks for
   its translation (or let the JS engine's own accesses do it).

3. For each paging level, EVICT a candidate set, then TIME the translation:
      evict(set_i); t0 = now(); touch(target); dt = now() - t0;
   A high dt means the MMU re-fetched a PTE from that set -> set_i holds a PTE
   for this level -> that yields the 9 offset bits for the level.

4. Concatenate the recovered per-level offsets to reconstruct the randomized
   virtual-address bits (code base / heap pointer).
```

Expected result: after collecting timing over the four levels, the attacker
recovers the ASLR'd bits of a chosen pointer and resolves the randomized base of
code or heap — entirely from a sandboxed JS context, in tens of seconds.

!!! warning "Hardware leak — software ASLR cannot patch it"
    Because the leak is the MMU caching PTEs, no amount of software re-randomization
    closes it without disrupting the page-table-walk caching itself; mitigations
    proposed include non-cacheable page-table walks or finer cache partitioning.

## Detection

Practically undetectable from inside the victim — it is timing only. Defensive
research focused on the browser side (coarsening JS timers) and on the
microarchitecture (page-table isolation in cache), not on detecting the probe.

## Mitigation

(*What stops it.*) Reducing/jittering high-resolution timers in browsers raises
the bar; architecturally, partitioned/randomized caches such as
[CEASER](ceaser-randomized-cache.md) and not caching page-table pages in the
shared LLC remove the channel. ASLR alone is not a defense against AnC.

## References

- VUSec. *AnC.* — <https://www.vusec.net/projects/anc/>
- Gras, Razavi, Bosman, Bos, Giuffrida. *ASLR on the Line: Practical Cache
  Attacks on the MMU.* NDSS 2017. —
  <https://www.ndss-symposium.org/ndss2017/ndss-2017-programme/aslrcache-practical-cache-attacks-mmu/>
