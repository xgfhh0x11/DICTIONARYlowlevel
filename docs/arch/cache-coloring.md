# Cache Coloring

> Partition a physically-indexed cache by allocating physical pages whose overlapping page-frame / set-index bits ("colors") differ, isolating security domains into disjoint cache sets — a defense, and a lens for reasoning about which sets an attacker can reach.

## Mechanism

!!! note "Why it works"
    In a physically-indexed set-associative cache, the **set index** is taken from
    physical-address bits. With 4 KiB pages, address bits `0..11` are the page
    offset (fixed by the page choice you already made) and bits `12+` come from the
    **physical page frame** the OS assigns. The set-index field therefore *straddles*
    the page boundary: some index bits live above bit 12 and are determined purely
    by which physical frame backs the page.

    Those overlapping bits are the page's **color**. Two pages with different colors
    are guaranteed to map to **disjoint cache sets**. By handing each security
    domain only frames of its own colors, the OS/hypervisor partitions the cache so
    one domain can neither evict nor probe the other's lines — defeating
    [Prime+Probe](../sidechannel/prime-probe.md) and conflict-based eviction across
    the boundary.

The number of colors is `(cache_size / (ways × page_size))`, i.e. the number of
distinct values the overlap bits can take. The Intel LLC uses **11 set-index
bits** (2048 sets); with 4 KiB pages the bits above the page offset give a modest
color count. The same overlap is what *attackers* exploit: knowing the color
constrains which sets a controlled page can occupy, aiding
[eviction-set construction](cache-eviction-set-construction.md).

!!! warning "Slicing breaks naive page coloring"
    On sliced Intel LLCs an undocumented hash spreads addresses across slices, so
    pages of the "same color" can still land in different slices and vice-versa.
    Page coloring cannot cleanly partition such a cache without first recovering the
    slice function — see
    [Cache Slice Selection Reverse Engineering](cache-slice-selection-reverse-engineering.md).

## Walkthrough

**1. Compute the color geometry** for the target cache:

```text
colors = cache_size / (ways * page_size)
# e.g. a 2 MiB, 16-way slice with 4 KiB pages:
#   2*1024*1024 / (16 * 4096) = 32 colors
# color = physical_index_bits that overlap with the page frame
```

**2. Identify a page's color from its physical address** (requires knowing the
PA, e.g. via a 2 MiB hugepage or `/proc/<pid>/pagemap`):

```c
// set-index bits that lie above the 12-bit page offset = the color
#define PAGE_SHIFT 12
#define SET_BITS   11           // Intel LLC: 2048 sets
unsigned color(uint64_t pa) {
    unsigned idx = (pa >> 6) & ((1u << SET_BITS) - 1); // 6 = log2(line)
    return idx >> (PAGE_SHIFT - 6);   // keep only bits above the page offset
}
```

**3. Enforce the partition (defensive use).** Allocate each domain frames whose
`color()` is in that domain's reserved set:

```text
$ ./coloralloc --domain A --colors 0-15
$ ./coloralloc --domain B --colors 16-31
verify: no PA in A and B shares a color  -> disjoint LLC sets  -> OK
```

A cross-domain Prime+Probe now fails: the prober's frames simply cannot index the
victim's sets, so no conflict misses encode the secret.

## Detection

Coloring is an allocation policy, not an event; verify it by sampling allocated
PAs and confirming domains never share a color. Absence of cross-domain
conflict-miss timing (a successful [Prime+Probe](../sidechannel/prime-probe.md)
returning noise) is the practical signal it is working.

## Mitigation

Cache coloring *is* a mitigation: it is one of the partitioning defenses
considered robust against conflict-based LLC side channels. Related/complementary
controls:

- Hardware way-partitioning (Intel CAT) isolates domains into separate ways
  instead of separate sets.
- Randomized/encrypted indexing (CEASER-style) defeats the eviction-set
  prerequisite a different way.

## References

- Gruss et al. / Inci et al. *Mapping the Intel Last-Level Cache.* IACR ePrint 2015/905 — <https://eprint.iacr.org/2015/905.pdf>
- Yarom et al. *Last-Level Cache Side-Channel Attacks are Practical.* IEEE S&P 2015 — <https://www.cse.iitb.ac.in/~biswa/courses/CS773/lectures/primeprobe.pdf>
