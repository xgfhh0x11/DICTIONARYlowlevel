# CROSS-X cross-cache attack

> A generalized, stable cross-cache "recycling" strategy that overflows the per-CPU partial list to force a victim slab back to the page allocator even on modern kernels where the classic technique fails.

## Mechanism

CROSS-X (CCS 2025, Kim/Song/Yun) formalizes the "recycling phase" — forcing the vulnerable slab back to the page allocator — and shows the long-used public technique fails on modern kernels. SLUB model: `kmem_cache` → per-CPU `kmem_cache_cpu` (active `c->slab`, `c->freelist`, per-CPU partial `c->partial`) and per-node `kmem_cache_node` (`n->partial`); list lengths bounded by `cpu_partial` (a.k.a. `cpu_partial_slabs`) and `min_partial`. A slab is discarded to the page allocator only when freeing an object makes it empty while it sits in an already-full per-node partial list.

!!! note
    Root cause they found: from v5.15 → v6.1 the size relationship between `cpu_partial` and `min_partial` reversed for ~half the generic caches (e.g. kmalloc-1024/2048 became `(cpu_partial, min_partial) = (3, 5)`). Because `min_partial > cpu_partial`, the classic "Partial Free" strategy can no longer overflow the per-node partial list, giving deterministic 0% recycling. CROSS-X's **Complete Free** strategy adds extra slab allocations to overflow the per-CPU partial list even in these reversal cases. A hybrid **SLUBStick + Complete Free** uses a timing side-channel during slab allocation to filter interfering allocations.

## Walkthrough

CROSS-X reviews four public recycling strategies and their limits:

- **Naïve** — allocate many objects, free all, hope for recycling; fails on migration timing.
- **Partial Free** (Jann Horn, CVE-2020-29661 exploit) — defragment, allocate `(cpu_partial+1)` slabs, place victim between two extra slabs, free to push slabs into the per-CPU partial list, then free one object per slab to overflow per-node partial and discard the victim slab.
- **Interleaving Cores** — the cross-CPU variant (fill one core's active slab, pin to another core, free to move the slab to that core's per-CPU partial list).
- **Timing Side-Channel** (Pspray / SLUBStick) — allocation that triggers slab creation takes measurably longer.

From 346 candidate objects, CROSS-X's ObjectFuzzer/ObjectEvaluator/ObjectMatcher identified **seven** versatile target objects (low same-cache and same-order noise): `timerfd_ctx`, `io_ring_ctx`, `msg_msg`, `pipe_inode_info`, `pipe_buffer`, `fsnotify_group`, `shmid_kernel`.

??? example "Results"
    Evaluated on synthetic cases plus nine real-world CVEs: >99% success idle and 85% busy. Complete Free worked for *all* caches across v5.15/v6.1/v6.6; SLUBStick + Complete Free reached 100% in nine caches and 99.97% in two more (v6.1 idle).

## Mitigation

From the paper: `RANDOM_KMALLOC_CACHES` adds only slight noise; `SLAB_BUCKETS` confines `msg_msg`/`memdup_user` but leaves netlink (`nla_memdup`/`nla_strdup`), eBPF loaders, and `memdup_user_nul` outside the fence and still shares SLUB internals. `SLAB_VIRTUAL` would directly block the recycling phase but is not mainline.

## References

- [CROSS-X: Generalized and Stable Cross-Cache Attack (CCS 2025 PDF)](https://kaist-hacking.github.io/pubs/2025/kim:crossx.pdf)
- [CROSS-X (ACM CCS 2025 proceedings)](https://dl.acm.org/doi/10.1145/3719027.3765152)
