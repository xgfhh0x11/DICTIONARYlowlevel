# SLUBStick software cross-cache arbitrary write

> Use a SLUB allocator timing side channel to make a software-only cross-cache attack reliable (>99%), elevating a limited heap vulnerability into an arbitrary page-table read/write — and thus full memory control.

## Mechanism

Cross-cache attacks free a slab so its pages return to the page allocator, then reallocate them to a different cache to overlay a victim object of another type. Their classic weakness is *uncertainty*: the attacker cannot reliably tell when the target slab page has actually been recycled, so success historically sat near ~40%, with failures often crashing the system.

!!! note
    SLUBStick (USENIX Security 2024, TU Graz) closes that gap with an **allocator timing side channel**: by measuring allocation latency it determines reliably whether a freed slab page has been returned and reused, raising cross-cache reliability **above 99%** for frequently used generic `kmalloc` caches. With reliable page reuse, it exploits kernel code patterns that manipulate **page tables**, escalating a limited heap primitive into an **arbitrary page-table read/write** — and therefore control over all of system memory, defeating SMEP, SMAP and KASLR.

## Walkthrough

The conceptual pipeline (from the paper) on top of an existing limited heap bug:

1. **Stabilize the heap** and use the timing side channel to observe when a target slab's pages are freed and recycled by the page allocator.
2. **Cross-cache pivot:** reallocate the recycled pages to a cache holding a sensitive object — specifically steer them to back a **page table** (PTE page).
3. **Arbitrary R/W:** the limited bug now corrupts a page-table entry; controlling a PTE yields read/write of any physical page, i.e. arbitrary kernel memory access.
4. **Escalate:** use the page-table primitive to patch credentials / kernel data and gain root.

??? example "Demonstrated scope"
    The authors report applicability to at least nine real CVEs (e.g. CVE-2023-3609, CVE-2022-32250, CVE-2022-29582, CVE-2022-27666, CVE-2021-4157, CVE-2021-3492), evaluated effective against SMEP, SMAP and KASLR.

## Detection

The defining behaviour is a tight loop of allocate/free/measure timing probes against a generic kmalloc cache plus mass page-table allocation — observable to allocator instrumentation and unusual page-table growth monitoring.

## Mitigation

Pinning slab page address spaces so freed slab pages cannot be re-typed (the `SLAB_VIRTUAL` proposal) directly defeats cross-cache reuse; reducing allocator timing observability and isolating page-table pages from generic caches also blunt the technique. Standard W^X/SMEP/SMAP/KASLR do **not** stop it.

## References

- [SLUBStick: Arbitrary Memory Writes through Practical Software Cross-Cache Attacks within the Linux Kernel (USENIX Security 2024)](https://www.usenix.org/conference/usenixsecurity24/presentation/maar-slubstick)
