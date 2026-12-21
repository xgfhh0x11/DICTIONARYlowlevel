# Freelist corruption

> Overwrite the next-pointer in a freed SLUB object so the corrupted value propagates into the per-CPU freelist and the allocator hands out an attacker-controlled address.

## Mechanism

SLUB's fast allocation path uses a per-CPU cache, `struct kmem_cache_cpu { void **freelist; unsigned long tid; struct slab *slab; ... }`. `slab_alloc_node()` fetches this via `this_cpu_ptr(s->cpu_slab)`, reads the next free object with `get_freepointer_safe()`, and updates `freelist` under a `tid`-guarded compare-and-swap (the `tid` provides ABA protection across preemption/migration). When the per-CPU freelist is empty the slow path `__slab_alloc()` refills it.

!!! note
    The corruption target is the next-pointer stored at `object + s->offset` inside a *free* chunk. When the allocator next pops that chunk, the (corrupted) next-pointer is loaded into `kmem_cache_cpu.freelist`. The following allocation therefore returns the attacker's value. Unlike a one-shot fake-object placement, corrupting the live per-CPU freelist steers a whole run of subsequent allocations, which is what makes it a general redirection primitive.

!!! warning
    A naive double-free that re-inserts the same object trips `BUG_ON(object == fp)` in `set_freepointer()` under hardening. The classic bypass builds an `A -> B -> A` chain so the head-equality check never fires on a single free.

## Walkthrough

Relevant per-CPU structure and accessors (`mm/slub.c`):

```c
struct kmem_cache_cpu {
        void            **freelist;  /* next available object */
        unsigned long   tid;         /* globally unique transaction id */
        struct slab     *slab;
};
```

Conceptual flow:

1. Identify a UAF or linear overflow that lets you write the next-pointer field of a *free* object in the target cache.
2. Overwrite it with `T`, the address you want allocations to return.
3. Allocate to consume the corrupted chunk; this loads `T` into the per-CPU `freelist`.
4. Allocate again — SLUB returns `T`. Combine with [fake object forgery](fake-object-forgery.md) (forge an object at `T`) or aim `T` at a sensitive structure to corrupt it directly.

Freelist randomization perturbs the layout: with `CONFIG_SLAB_FREELIST_RANDOM`, freshly created slabs hand out objects in a Fisher-Yates-shuffled order (`shuffle_freelist()` / `s->random_seq`), so spray addresses are not sequential.

## Detection

A bad free pointer that points outside any slab oopses on the next allocation; `slub_debug=FZP` (sanity checks, redzone, poison) catches many freelist anomalies at the cost of performance. KEDR/KASAN builds will also flag the underlying UAF/overflow that enables the corruption.

## Mitigation

`CONFIG_SLAB_FREELIST_HARDENED` XOR-mangles the next-pointer with a per-cache secret, so a forged pointer decodes to garbage unless `s->random` is leaked; `CONFIG_SLAB_FREELIST_RANDOM` removes deterministic adjacency. These are the same defenses discussed under [freelist poisoning](freelist-poisoning.md).

## References

- [SLUB Allocator Internals (kernel-internals.org)](https://kernel-internals.org/mm/slab-internals/)
- [mm: Add SLUB free list pointer obfuscation (kernel-hardening list)](https://www.openwall.com/lists/kernel-hardening/2017/08/02/7)
- [How a simple Linux kernel memory corruption bug can lead to complete system compromise (Project Zero)](https://projectzero.google/2021/10/how-simple-linux-kernel-memory.html)
