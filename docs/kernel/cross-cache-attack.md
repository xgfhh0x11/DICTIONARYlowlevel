# Cross-cache attack (slab type confusion via page reuse)

> Free an entire slab so its pages return to the buddy allocator, then reallocate that page to a different cache, overlaying a victim object of another type onto a dangling reference.

## Mechanism

In the SLUB allocator, objects of a given size live in slabs (one or more contiguous pages). A slab's backing pages are returned to the page (buddy) allocator only under specific conditions: the slab must not be the active per-CPU slab, and the per-CPU partial slab list must be full (a slab is discarded when freeing its last object while it sits in an already-full per-node partial list).

!!! note
    Once all objects in a target slab are freed and the slab is discarded, its pages go back to the buddy/PCP allocator. The attacker then sprays a *different* victim cache that draws from the same page order (e.g. kmalloc-32 and the freed slab both use order-0 pages), so the victim cache reuses the freed pages — overlaying a victim object of a different type onto memory the attacker still holds a dangling reference to. That cross-type overlap is the type confusion, and it bypasses same-cache hardening like `RANDOM_KMALLOC_CACHES`.

## Walkthrough

Against a deliberately vulnerable module that fails to clear a freed reference (r1ru):

1. Read `/sys/kernel/slab/<CACHE>/objs_per_slab` and `cpu_partial` (example: 8 objs/slab, `cpu_partial = 52` ⇒ 424 allocations to fill).
2. Allocate `objs_per_slab * (cpu_partial + 1)` objects across many slabs.
3. Allocate one more object to force a *new* active slab, so the previous full slabs become dormant (eligible for discard).
4. Free objects in alternating (even-numbered) slabs only — "if continuous pages are freed, the buddy allocator will merge them" into higher-order pages, so non-contiguous freeing keeps them as order-0 pages.
5. Reclaim: open `/proc/self/stat` repeatedly to allocate ~32 `struct seq_operations` objects from **kmalloc-32** (order-0), reusing the freed pages.
6. Exploit: the module's `CMD_WRITE` overwrites the function pointers in `seq_operations`; calling `read()` on the proc file invokes the corrupted handler → RIP control.

## Mitigation

SLUB-side defenses (`RANDOM_KMALLOC_CACHES`, `SLAB_BUCKETS`, separation of `kmalloc-cg-*`) hinder *same-cache* spraying but do not stop cross-cache, which is why it is the go-to bypass. The proposed direct mitigation is `SLAB_VIRTUAL`, which pins slab page address spaces so freed slab pages cannot be re-typed; it is not mainline due to overhead.

## References

- [Linux Kernel Exploitation - Cross-Cache Attack (r1ru)](https://r1ru.github.io/posts/1/)
- [Prevent cross-cache attacks in the SLUB allocator (LWN)](https://lwn.net/Articles/944647/)
