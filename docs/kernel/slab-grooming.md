# Slab grooming

> Deterministically arrange SLUB slab and page-allocator layout via controlled alloc/free so a victim object lands adjacent to, or reuses the slot of, an attacker-controlled object.

## Mechanism

SLUB hands out objects of a given size from slabs (one or more contiguous pages). Allocation order within a slab is largely deterministic (LIFO from the per-CPU freelist), and when a cache is exhausted SLUB requests a fresh slab from the buddy/page allocator. An attacker who understands those rules can pre-shape the heap so the next allocation lands exactly where wanted.

!!! note
    Grooming exploits the interaction between SLUB and the page allocator. By (1) pre-filling the target `kmalloc-N` cache to consume partial-slab slack, then (2) draining the page-allocator freelists with same-order allocations, an attacker forces a fresh slab to be carved from a *known* page, making the placement of subsequent victim/attacker objects deterministic — adjacency for overflows, or precise slot reuse for UAF reclaim.

## Walkthrough

The canonical deterministic sequence (from Project Zero's CVE-2017-7308 packet-socket exploit, where `packet_sock` ≈1920 B rounds to `kmalloc-2048`, whose slabs are `0x8000`):

1. **Fill the cache:** allocate ~512 `packet_sock` objects to use up partial-slab slack in kmalloc-2048.
2. **Drain the page allocator:** allocate ~1024 `0x8000` ring-buffer blocks so the page allocator's relevant freelists are emptied and predictable.
3. **Place the controlled block:** allocate the exploit's `0x8000` ring-buffer block — now guaranteed adjacent placement.
4. **Place the victims:** allocate victim `packet_sock` structs so they land immediately after the overflow target.

```c
// Sketch: exhaust kmalloc-2048, then allocate adjacent 0x8000 blocks via packet rings.
for (i = 0; i < 512;  i++)  s[i]  = socket(AF_PACKET, SOCK_RAW, 0);   // packet_sock
for (i = 0; i < 1024; i++)  drain_ring_block(0x8000);                  // drain page alloc
alloc_controlled_ring_block(0x8000);                                   // adjacent block
for (i = 0; i < N;    i++)  v[i]  = socket(AF_PACKET, SOCK_RAW, 0);    // victims after target
```

Expected result: a controlled allocation reliably adjacent to (or reused by) the victim, so an OOB write or UAF reclaim hits a chosen target rather than random memory.

## Mitigation

`CONFIG_SLAB_FREELIST_RANDOM` perturbs intra-slab order; `RANDOM_KMALLOC_CACHES` / `SLAB_BUCKETS` separate allocation sites; page-allocator freelist randomization (`CONFIG_SHUFFLE_PAGE_ALLOCATOR`) reduces cross-cache adjacency determinism — all degrade, but do not eliminate, grooming reliability.

## References

- [Exploiting the Linux kernel via packet sockets (Project Zero, CVE-2017-7308)](https://projectzero.google/2017/05/exploiting-linux-kernel-via-packet.html)
