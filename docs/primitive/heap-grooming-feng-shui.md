# Heap grooming / feng shui

> Arranging heap allocations so an attacker-controlled chunk lands adjacent to (or overlapping) a victim object.

## Mechanism

Heap feng shui (a.k.a. heap grooming) is "a technique used in exploits to facilitate
arbitrary code execution" by "making heap allocations of carefully selected sizes" to
force a deterministic heap layout. The goal is to place an attacker-controlled chunk
immediately adjacent to — or overlapping — a victim object so that a separate corruption
primitive lands on a useful target.

!!! note
    Grooming is not itself a bug; it is layout manipulation that makes an existing
    `heap-buffer-overflow`, `use-after-free`, or `double-free` *reliable*. It exploits the
    determinism of allocator bins/size-classes: same-size frees and allocations control
    bin order, so the next request returns a predictable slot.

## Walkthrough

The canonical move: a heap overflow's danger is "overwriting data, most importantly
pointers," so the attacker grooms the heap to position an object containing sensitive code
pointers (a vtable or function pointer) directly after the overflowable object; the
overflow then walks into that pointer. The documented feng-shui example aligns "a dangling
pointer … with a portion of an attacker-controlled chunk" — i.e. freeing and re-allocating
in a chosen order so a UAF dangling pointer overlaps controlled bytes.

In glibc tcache/fastbin terms this means: allocate many objects of the victim's size
class, free them in a controlled order to shape the bin, then re-request so the next
`malloc` returns the slot adjacent to or overlapping the target.

!!! warning
    Grooming is allocator-specific. tcache LIFO behaviour, fastbin ordering, and kernel
    SLUB per-CPU freelists each require a different shaping recipe; see `heap-spray` for the
    mass-allocation reclaim variant.

## Detection

Grooming itself produces no error. What is detectable is the corruption it enables — ASan
`heap-buffer-overflow`/`heap-use-after-free`, or glibc integrity aborts such as
`corrupted size vs. prev_size`.

## Mitigation

Allocator randomization/hardening (heap layout randomization, randomized slab/bucket
caches), safe-unlinking and bin integrity checks, and segregating attacker-influenced
allocations from sensitive objects so adjacency is less useful.

## References

- [Heap feng shui (Wikipedia)](https://en.wikipedia.org/wiki/Heap_feng_shui)
- [Heap Overflow — ir0nstone Binary Exploitation notes](https://ir0nstone.gitbook.io/notes/binexp/heap/heap-overflow)
