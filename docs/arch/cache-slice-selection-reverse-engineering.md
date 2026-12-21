# Cache Slice Selection Reverse Engineering

> Recover the undocumented hash that maps a physical address to one of an Intel LLC's per-core slices, so eviction sets, page coloring, and cross-core attacks can target the *right* slice — Maurice et al.'s performance-counter method.

## Mechanism

!!! note "Why it works"
    Intel's last-level cache is split into **one slice per core**, and an
    undocumented **complex addressing** function hashes each physical address to a
    slice to spread traffic evenly. The set index alone no longer tells you where a
    line lives: two addresses with identical set-index bits can sit in *different*
    slices, so naive congruence reasoning (and naive page coloring) breaks.

    The slice function turns out to be **linear**: each output bit is an **XOR of a
    fixed subset of physical-address bits**. Because it is linear and physical-only,
    it can be recovered by observing, for many known physical addresses, which slice
    each lands in — then solving for the XOR masks. Once known, you can *compute* the
    slice of any address instead of probing, which makes
    [eviction-set construction](cache-eviction-set-construction.md) and cross-core
    [Prime+Probe](../sidechannel/prime-probe.md) far more efficient.

The clean signal comes from **uncore CBo (cache-box) performance counters**: each
slice has its own counter, so an access to a slice increments only that slice's
LLC-lookup counter, directly revealing the mapping without timing noise.

## Walkthrough

The MIAOUS-group `slice-reverse` code follows three stages.

**1. Get known physical addresses.** Allocate from hugepages so low PA bits are
known — "2MB pages for Core machines, 1GB for Xeon machines":

```text
mmap a hugepage  ->  PA low bits fixed by 2MiB/1GiB alignment
walk the buffer with a 64-byte stride (one cache line per step)
```

**2. Program the per-slice CBo counters and scan.** For each line, access it and
read which slice's counter moved — the `scan` program "allocates some memory and
outputs the count of access for each slice, for each address (with a 64B stride)":

```text
$ ./scan
addr 0x... -> slice 0 (count 1024, others ~0)
addr 0x... -> slice 3 (count 1019, others ~0)
...
# each 64B line is unambiguously attributed to one slice
```

**3. Solve for the XOR masks.** Treat each observed `(PA, slice)` as a linear
constraint; the slice bits are XORs of PA bits. With enough samples, recover one
mask per output bit:

```text
# illustrative form (exact bits are CPU-specific):
o0 = b_i  XOR b_j  XOR b_k ...
o1 = b_l  XOR b_m  XOR ...
# of slices = 2^(number of output bits); function generalizes to all PAs
```

??? example "Why counters beat timing"
    A timing/eviction approach must distinguish a hit from a miss across noise and
    prefetch effects for every probe. The CBo counters report the slice *directly*
    and per-access, which the authors use to "reduce the error rate in the slice
    identification method" and to extrapolate the mapping to untested addresses.

!!! warning "Function is microarchitecture- and topology-specific"
    The masks depend on the CPU model and the **number of active slices/cores**
    (non-power-of-two core counts complicate the hash). Recover it per machine; a
    mask from Sandy Bridge will not match Kaby Lake. The repo notes Kaby Lake
    updates for exactly this reason.

## Mitigation

Slice hashing is itself partly a side-channel *obstacle*, but once reversed it
*enables* attacks, so defenses target the downstream primitive:

- Randomized/encrypted cache indexing (CEASER-style) periodically remaps lines so
  a recovered slice/eviction mapping decays.
- Way-partitioning (Intel CAT) isolates domains regardless of slice mapping.
- Reversing the function is what lets page coloring work on sliced caches —
  see [Cache Coloring](cache-coloring.md).

## References

- Maurice, Le Scouarnec, Neumann, Heen, Francillon. *Reverse Engineering Intel Last-Level Cache Complex Addressing Using Performance Counters.* RAID 2015 — <https://cmaurice.fr/pdf/raid15_maurice.pdf>
- MIAOUS-group, *slice-reverse* implementation — <https://github.com/MIAOUS-group/slice-reverse>
- Inci, Gulmezoglu, Eisenbarth, Sunar et al. *Mapping the Intel Last-Level Cache.* IACR ePrint 2015/905 — <https://eprint.iacr.org/2015/905.pdf>
