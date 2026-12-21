# Page-level cross-cache attack

> A cross-cache variant that operates at page-allocator granularity: free a slab page back to the buddy allocator and reclaim it as a *different kind of page* (another slab, or a hardware page table), crossing object types instead of just slab caches.

## Mechanism

!!! note
    A classic cross-cache attack frees a whole slab so its page returns to the buddy allocator,
    then reallocates that page to a *different `kmem_cache`* — escaping the original cache's
    isolation. The page-level variant pushes the same invariant further: the recycled page need
    not become another slab at all. Because the buddy allocator serves pages to *every*
    consumer — SLUB refill, pipe buffers, and **page tables** — the freed page can be reclaimed
    as raw page-table memory. The unit of crossing is the **page**, not the cache, so the bug's
    original size class becomes irrelevant and the attacker chooses the victim type by deciding
    what to allocate next.

## Walkthrough

The Flipping Pages exploit (CVE-2024-1086) is the canonical page-level cross-cache: a double-free
in `nft_verdict_init()` / `nf_hook_slow()` is steered so the verdict `0xffff0000` is read as
`NF_DROP` (calling `kfree_skb_reason()`) yet returns `NF_ACCEPT`, producing a second free.

```c
/* Force the buggy allocation OUT of the slab and into the page allocator:
   sk_buff->head over KMALLOC_MAX_CACHE_SIZE (PAGE_SIZE*2) uses the buddy
   allocator. A ~32KB packet forces an order-4 (16-page) allocation. */
send_oversized_packet(sock, 32 * 1024);
```

Refcount juggling keeps the double-free from underflowing:

```c
/* First free drops the page refcount to 0; a reallocation reincarnates
   the page before the second free, so put_page_testzero() doesn't trip:
   "When we free the page for the 2nd time, the refcount will be
    decremented to -1 and it will not be freed" without that intervening
   allocation. */
```

Crossing from slab page to page-table page via PCP draining:

```c
/* Order >=4 lives in the buddy global pool; order 0-3 are cached in
   per-CPU (PCP) freelists. Drain PCP by mass order-0 allocations so the
   freed order-4 region is split and refilled via rmqueue_bulk(). */

/* Spray ~16,000 PTEs (order-0). Allocating PMDs also pulls child PTE +
   userland pages from the same freelist -> ~50% PMD / 50% PTE, giving
   deterministic page-table placement onto the freed region. */
```

??? example "From overlap to arbitrary read/write (Dirty Pagedirectory)"
    Once a PTE page and a PMD page are double-allocated to the *same* physical frame, a write to
    a userland address (e.g. `0x40000000`) simultaneously edits the PTE word (both alias the same
    physical memory). `fork()` + `munmap()` in the child flushes the TLB so the forged
    translation takes effect; reading the matching higher-level address then dereferences
    arbitrary physical memory. The exploit scans physical kernel memory for `modprobe_path` and
    overwrites it with `/proc/self/fd/<fd>` pointing at a memfd privesc script. See
    [page table manipulation attack](page-table-manipulation-attack.md).

!!! warning
    Page order and zone must line up. Orders ≤1 stay in the slab allocator; orders 0–3 cache in
    PCP; orders ≥4 come from the buddy global pool. `CONFIG_INIT_ON_ALLOC_DEFAULT_ON=y` zeroes
    pages on allocation and can trip `bad_page()` detection on v6.4+, so the reclaim path and
    target kernel config must be matched precisely.

## Detection

Oversized network packets driving buddy-order allocations, mass PTE/PMD allocation storms
draining PCP lists, and post-exploit artifacts (overwritten `modprobe_path`, kernel-physical
frames mapped into userspace) are observable.

## Mitigation

- `SLAB_VIRTUAL` / page isolation keeps freed slab pages from being reissued as foreign-type
  pages (including page tables), defeating the cross.
- Restricting unprivileged userns removes the `nf_tables` reachability the exploit relies on.
- The `nft_verdict_init()` fix restricts verdicts to `NF_ACCEPT/DROP/QUEUE`, closing the bug
  that bootstraps this particular chain.

See also [cross-cache attack](cross-cache-attack.md),
[nf_tables Flipping Pages double-free](nf-tables-flipping-pages-double-free.md),
[Dirty Pagetable](dirty-pagetable-page-table-data-only-attack.md).

## References

- [Flipping Pages: An analysis of CVE-2024-1086 and hardened exploitation techniques (pwning.tech)](https://pwning.tech/nftables/)
- [Dirty Pagetable (Nicolas Wu / yanglingxi1993)](https://yanglingxi1993.github.io/dirty_pagetable/dirty_pagetable.html)
