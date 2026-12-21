# Heap localization

> Use an L1-cache Prime+Probe side channel to recover the exact intra-page slot of a kernel heap object, making SLUB grooming deterministic without any memory disclosure.

## Mechanism

The buddy allocator hands pages to SLUB, which carves them into objects; freelist randomization (`CONFIG_SLAB_FREELIST_RANDOM`) breaks the assumption that sprayed objects occupy sequential, predictable slots. Heap Localization (Lee et al., IEEE S&P 2026) sidesteps that uncertainty by reading the object's position out of the CPU cache rather than out of kernel memory.

!!! note
    The exploited hardware invariant is that the L1 data cache is **VIPT** (virtually-indexed, physically-tagged): the set index comes from the low 12 bits of the virtual address. With 64-byte lines and 64 sets, a 4 KB page maps one-to-one onto cache lines. Observing *which* cache line a kernel access touches therefore reveals the intra-page offset of the accessed object — recovering its slot with no kernel-memory read at all.

!!! warning
    The primitive relies on shared L1 hardware indexing, independent of SLUB internals, so cache-partitioning-agnostic mitigations (randomized kmalloc caches, slab buckets, freelist randomization, KASLR, SMAP/SMEP, KPTI) change *which* cache co-hosts objects but do not defeat the localization itself.

## Walkthrough

From the paper (evaluated on Linux v6.16), the localization object is `msg_msg` — it has distinct allocate/deallocate/access primitives and few extraneous kernel accesses, so its cache footprint is clean:

1. **Drain** the target cache to a fresh, empty page so the vulnerable object and the localization object will co-reside on it.
2. **Probe**: allocate one `msg_msg`, run Prime+Probe over the L1 sets, and read off its intra-page offset. Repeat until the localization object occupies the desired slot.
3. **Swap**: exploit SLUB's LIFO freelist — free the `msg_msg` at the desired slot, then immediately allocate the *vulnerable* object so it reuses exactly that slot. The window is tiny, which resists interleaving.

??? example "Cross-cache alignment"
    For a cross-cache step (e.g. kmalloc-128 vs `cred_jar` at 192 bytes), the two object sizes only align at common multiples (e.g. 1920), so localization fixes the precise co-resident slot. The paper reports ~99.3% reliability idle / ~95.7% under load and six end-to-end privilege escalations across four CVEs.

Note: some CTF write-ups informally use "heap localization" to mean *pinning to one CPU* (`sched_setaffinity()` with `CPU_SET`) so allocations share a single per-CPU slab. That is a real grooming aid but is not the named technique above and is not generally called "heap localization" in those sources.

## Mitigation

The paper notes brute-force "retry until last slot" grooming raises panic probability and produces detectable anomalies, which Heap Localization avoids by being deterministic. Defences would need to break the VIPT timing signal (cache partitioning / flushing across the user-kernel boundary) rather than only randomizing slab layout. PoC: `github.com/MPI-SysSec/Heap-Localization`.

## References

- [Heap Localization: Cache Side-Channel based Linux Kernel Heap Exploit Techniques (IEEE S&P 2026, PDF)](https://leeyoochan.github.io/assets/pdf/Heap_Localization_SP_2026.pdf)
- [xairy/linux-kernel-exploitation (README)](https://github.com/xairy/linux-kernel-exploitation/blob/master/README.md?plain=1)
