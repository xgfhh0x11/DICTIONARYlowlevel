# kmalloc cache feng shui

> Drive the SLUB allocator's per-cache freelist into a known state by spraying, selectively freeing, and reclaiming objects of a chosen size — so that a vulnerable object and an attacker-controlled object land adjacent or overlapping by construction, not by luck.

## Mechanism

SLUB serves `kmalloc(n)` from a size-class cache (`kmalloc-32`, `kmalloc-64`, …). Each cache hands out objects from a slab (one or more pages) via a per-CPU *freelist*. The defining property the attacker leans on: the freelist is **LIFO** — the most recently freed object is the next one allocated. Allocation order within a fresh slab is otherwise sequential (ascending addresses), so an empty slab fills predictably.

!!! note
    "Feng shui" is the deliberate arrangement of these allocations so the heap reaches a layout you can reason about. Three levers do all the work: (1) **LIFO reuse** — free object X, the next same-size `kmalloc` returns X; (2) **sequential fill of fresh slabs** — once a slab is new and empty, consecutive allocations are address-adjacent, which is what an overflow needs; (3) **cache merging** — many distinct `kmalloc` callers share one cache by size, so an attacker-reachable spray object and a victim object of the same size compete for the *same* freelist. By exhausting partial slabs first (so subsequent allocations come from fresh, ordered slabs), then punching holes with targeted frees, you place the vulnerable object exactly where the next reclaim spray will overwrite it (UAF) or next to what you will overflow into (OOB).

The invariant: allocator placement is a deterministic function of allocation/free order *if* you first remove the entropy — pre-existing free holes and (on modern kernels) freelist randomisation — by exhausting and re-filling caches.

## Walkthrough

A canonical UAF-reclaim groom against `kmalloc-32`:

1. **Inspect the target cache.** `/sys/kernel/slab/<cache>` exposes the geometry you need to plan the spray:

```text
$ cat /sys/kernel/slab/kmalloc-32/objs_per_slab
128
$ cat /sys/kernel/slab/kmalloc-32/cpu_partial
30
$ ls -l /sys/kernel/slab/kmalloc-32        # aliasing: which callers merge here
... kmalloc-32 -> :t-0000032
```

2. **Defragment / exhaust partial slabs.** Spray enough same-size objects to consume existing free holes so further allocations come from fresh, sequentially-filled slabs:

```c
for (int i = 0; i < objs_per_slab * (cpu_partial + 2); i++)
    spray_obj();          // any kmalloc-32 allocation you control (e.g. msg_msg seg, key payload)
```

3. **Place the victim, then a hole.** Allocate the vulnerable object so it sits in a fresh slab, then free it (UAF) or free the neighbour you intend to overflow into.

4. **Reclaim with a controlled object.** Because of LIFO, the very next same-size allocation reuses the freed slot. Spray the reclaim object so it overlays the dangling chunk:

```c
free(victim);                         // creates the hole / dangling pointer
for (int i = 0; i < 64; i++)
    open("/proc/self/stat");          // sprays struct seq_operations into kmalloc-32 -> overlaps victim
```

Now the dangling reference and the `seq_operations` (function pointers) alias the same bytes — the setup for a leak ([kernel-base-leak-via-ops-pointer.md](kernel-base-leak-via-ops-pointer.md)) or a hijack ([kernel-function-pointer-overwrite.md](kernel-function-pointer-overwrite.md)).

!!! warning
    `CONFIG_SLAB_FREELIST_RANDOM` shuffles the per-slab free order with Fisher-Yates, so "free X then alloc" no longer trivially returns X's neighbour in address order. The countermeasure is to stop relying on sequential adjacency: punch **many** holes and spray **many** reclaimers, then detect *which* one overlapped (e.g. which sprayed object now reads back corrupted) rather than predicting it. Also beware cross-CPU effects — the per-CPU freelist is per-core, so pin your threads (`sched_setaffinity`) or your free and reclaim may hit different freelists. Finally, `SLAB_ACCOUNT`/`kmalloc-cg-*` and `RANDOM_KMALLOC_CACHES` split callers into separate caches, so confirm via the `/sys/kernel/slab` alias that your spray object and victim actually share a cache.

## Detection

- KASAN/KFENCE observe the UAF/overflow that the groom sets up, independent of how cleanly the heap was arranged.
- Spray signatures: large bursts of same-size allocations (mass `msgsnd`, `open("/proc/self/stat")`, key/`add_key`, `sendmsg` with crafted ancillary data) immediately followed by frees.

## Mitigation

- **`CONFIG_SLAB_FREELIST_RANDOM`** removes deterministic intra-slab ordering.
- **`CONFIG_SLAB_FREELIST_HARDENED`** XOR-obfuscates the freelist next-pointer, blocking freelist-pointer corruption variants (see [freelist-poisoning.md](freelist-poisoning.md)).
- **`RANDOM_KMALLOC_CACHES`** and **`kmalloc-cg-*` separation** reduce cache merging, so attacker spray objects and victims less often share a freelist — pushing attackers toward [cross-cache-attack.md](cross-cache-attack.md).
- Quarantine-style delayed free (KASAN `SLAB_QUARANTINE`) holds freed objects before reuse, denying the immediate LIFO reclaim.

## References

- [Linux kernel heap feng shui in 2022 (Vitaly Nikolenko / duasynt) — LIFO freelist, spray/free/refill, cache exhaustion, freelist randomisation, /sys/kernel/slab aliasing](https://duasynt.com/blog/linux-kernel-heap-feng-shui-2022)
- [Linux Kernel universal heap spray (Vitaly Nikolenko / duasynt) — reclaiming a freed chunk with a controlled same-size allocation](https://duasynt.com/blog/linux-kernel-heap-spray)
- [Linux kernel heap quarantine versus use-after-free exploits (Alexander Popov) — delayed-free mitigation against immediate reclaim](https://a13xp0p0v.github.io/2020/11/30/slab-quarantine.html)
