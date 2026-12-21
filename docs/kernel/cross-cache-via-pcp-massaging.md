# Cross-cache via PCP massaging

> Shape the per-CPU page (PCP) freelist so a freed slab page is handed back to a chosen victim cache deterministically, turning probabilistic cross-cache into a precise one.

## Mechanism

The per-CPU Pageset (PCP) allocator sits in front of the buddy allocator and serves small-order (order ≤ `PAGE_ALLOC_COSTLY_ORDER` = 3) page requests from a per-CPU freelist without global locks. PCP state lives in `struct per_cpu_pages` (fields include `lists[]`, `count`, `batch`, `high`), with list indices computed by `order_to_pindex()` as `(MIGRATE_PCPTYPES * order) + migratetype`. An empty PCP list is refilled in bulk via `rmqueue_bulk()`/`__rmqueue()` (`batch` pages at a time); above the `high` watermark, `free_pcppages_bulk()` spills back to the buddy free lists.

!!! note
    Both PCP and buddy free lists are LIFO — that determinism is the lever. By massaging the order-0 PCP list, the attacker controls *exactly which freed page* the victim cache will receive when it next needs a slab, making cross-cache deterministic rather than probabilistic.

## Walkthrough

"Game of Cross Cache" (BH Asia 2024), a real Android case (victim = order-0 slab, attacker spray = order-3 kmalloc):

- Properties relied on: "Order-0 allocation and releasing will use pcplist first, stack-liked way"; "Flushing for the pcplist: flush from tail."
1. Pin the task to one CPU (`cpu#0`).
2. Defragmentation — drain partially-free slabs of their free objects.
3. Allocate ~`objs_per_slab * (1 + cpu_partial)` objects.
4. Allocate the maximum number of order-0 pages that fit in the pcplist, so releasing them "will definitely trigger the flushing of pcplist later."
5. Allocate a few hundred *physically contiguous* order-0 pages from the **UNMOVABLE** `free_area` (requirements: many order-0 pages, UNMOVABLE, "relatively clean"). The page-spray primitive is the **pipe** (writing to a pipe allocates an order-0 page; reading frees it).
6. Create "order-0 page holes" by releasing one order-0 page every 8 pages, shaping the pcplist with attacker-controlled holes.
7. Trigger the cross-cache workflow so the freed victim slab lands in a known hole, then occupy all other holes (e.g. with ION pages) except the one reused as the new victim slab → deterministic reuse.

??? example "Academic treatment (PCPLOST, NDSS 2026)"
    "Cross-Cache Attacks for the Linux Kernel via PCP Massaging" describes "a cross-cache memory massaging technique that bypasses mainline mitigations by carefully using side channels to infer the kernel allocator's internal state," reporting >90% success at obtaining a cross-cache layout, validated on 6 public CVEs.

## Mitigation

`SLAB_VIRTUAL` (research) would block the recycling/page-reuse step entirely. PCP-aware noise reduction and disabling unprivileged page-spray primitives raise the cost of deterministic massaging.

## References

- [Game of Cross Cache (BH Asia 2024, Wu)](https://i.blackhat.com/Asia-24/Presentations/Asia-24-Wu-Game-of-Cross-Cache.pdf)
- [A Quick Dive Into The Linux Kernel Page Allocator (syst3mfailure)](https://syst3mfailure.io/linux-page-allocator/)
- [Cross-Cache Attacks via PCP Massaging (NDSS)](https://www.ndss-symposium.org/ndss-paper/cross-cache-attacks-for-the-linux-kernel-via-pcp-massaging/)
