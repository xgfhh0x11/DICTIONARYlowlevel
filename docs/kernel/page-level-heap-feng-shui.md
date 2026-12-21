# Page-level heap feng shui

> Grooming memory at the granularity of 4 KB physical pages in the buddy allocator (not individual slab objects) so that a freed page is deterministically reclaimed by the slab cache or object the attacker wants to corrupt.

## Mechanism

!!! note
    Classic slab feng shui rearranges objects *inside* a slab. Page-level feng shui
    operates one level down: it arranges whole **4 KB pages** in the buddy (page)
    allocator. The invariant it exploits is the SLUB↔buddy boundary: when a slab cache
    needs memory it asks the buddy allocator for a page (or compound page); when a
    slab's pages drain it returns them to the buddy allocator's free lists / per-CPU
    page (PCP) lists. Because the buddy allocator is LIFO-ish per order and per-CPU,
    an attacker who controls the *order in which pages are freed and re-requested* can
    predict which slab cache (or which page-mapping object) will claim a specific
    freed page — independent of `CONFIG_SLAB_FREELIST_RANDOM`, which only randomizes
    object order *within* a slab, not page order between caches.

The two dominant uses differ by bug class (per the Phrack 71 "novel page-UAF exploit
strategy"):

- **OOB feng shui:** saturate one page with vulnerable objects, then allocate target
  objects so the slab requests the *next* page. The last vulnerable object on page 1
  ends up physically adjacent to the first target object on page 2, so an overflow
  crosses the page boundary into the target.
- **UAF / page-UAF feng shui:** arrange a "bridge" object — a slab object that owns a
  `struct page *` — next to the vulnerable object, corrupt or free so the *page itself*
  is returned to the buddy allocator while a dangling reference survives, then re-spray
  to reclaim that page with the victim slab/object.

!!! warning
    Page-level grooming is order- and timing-sensitive: PCP lists are per-CPU, so the
    attacker usually pins to one CPU (`sched_setaffinity`) and drains/refills PCP lists
    so the target allocation pulls the just-freed page. Numbers below are
    target-specific — do not hardcode them.

## Walkthrough

The general OOB page-boundary groom (conceptual, from the Phrack strategy):

```c
/* 1. Pin to one CPU so per-CPU page (PCP) lists are deterministic. */
cpu_set_t set; CPU_ZERO(&set); CPU_SET(0, &set);
sched_setaffinity(0, sizeof(set), &set);

/* 2. Saturate the current slab page with vulnerable objects so the
 *    cache is forced to request a fresh page from the buddy allocator. */
for (int i = 0; i < OBJS_PER_PAGE; i++)
    alloc_vulnerable_object();

/* 3. Allocate the target object: the slab now serves it from the page
 *    that immediately follows the vulnerable object's page. The last
 *    vuln object on page N is adjacent to the first target on page N+1. */
alloc_target_object();

/* 4. Trigger the out-of-bounds write: it spills off the end of page N
 *    into the target object at the start of page N+1.                 */
trigger_oob_write();
```

For the page-UAF variant, "bridge" objects let you free a page out from under a slab.
Phrack's strategy and the PageJack work both note these page-owning slab objects:

```text
pipe_buffer->page          (the pipe array, kmalloc-192 / kmalloc-1k by pipe size)
configfs_buffer->page      (kmalloc-128)
bio_vec->bv_page           (variable)
wait_page_queue->page      (variable)
```

Freeing such a bridge object (or closing its pipe) returns its backing 4 KB page to
the buddy allocator, which can then hand it to a *dedicated* slab cache (e.g. the
`cred` or `file` cache) on the next spray — see
[pagejack-page-level-uaf](pagejack-page-level-uaf.md) for turning this into a
page-level UAF read/write primitive, and
[page-uaf](page-uaf.md) / [page-spray](page-spray.md) for the reclaim step.

??? example "Why it sidesteps cross-cache fragility"
    A traditional cross-cache attack frees an *entire slab* of vulnerable objects to
    push the slab's page back to the buddy allocator, then reclaims it with a
    different cache. That requires emptying every object on the slab and racing the
    page-reclaim heuristics, which is fragile. Page-level feng shui that pivots through
    a single page-owning bridge object frees exactly one page deterministically,
    raising end-to-end reliability (the Phrack work reports moving from ~75% to
    90–100% on its case studies). The CVEs studied include CVE-2023-5345,
    CVE-2022-0995, CVE-2022-0185, and CVE-2021-22555.

## Mitigation

`CONFIG_SLAB_FREELIST_RANDOM` does not help — it randomizes intra-slab object order,
not page order. Google's proposed `CONFIG_SLAB_VIRTUAL` (virtually-mapped slabs that
never reuse a virtual slab range for a different cache) defeats *object-level*
cross-cache, but page-level UAF that reads/writes the freed *physical* page through a
dangling `struct page *` can still bypass it, because it operates on physical pages,
not slab virtual addresses.

## References

- [A novel page-UAF exploit strategy (Phrack 71:13)](https://phrack.org/issues/71/13)
- [Take a Step Further: Understanding Page Spray in Linux Kernel Exploitation (arXiv:2406.02624)](https://arxiv.org/html/2406.02624v2)
- [PageJack: A Powerful Exploit Technique With Page-Level UAF (Black Hat USA 2024)](https://i.blackhat.com/BH-US-24/Presentations/US24-Qian-PageJack-A-Powerful-Exploit-Technique-With-Page-Level-UAF-Thursday.pdf)
