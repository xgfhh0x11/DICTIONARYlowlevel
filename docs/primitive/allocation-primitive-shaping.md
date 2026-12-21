# Allocation primitive shaping

> Trigger controlled allocations and frees (size, count, order, timing) to deterministically arrange the heap for a follow-on corruption.

## Mechanism

!!! note
    General-purpose heap allocators are **deterministic**: given the same
    sequence of `malloc`/`free`, chunks land in predictable locations, and
    recently-freed chunks are recycled in a defined order (bins/free-lists).
    "Allocation primitive shaping" is the attacker capability to drive that
    sequence — choosing chunk *size*, *count*, *order*, and *timing* — so the
    heap reaches a layout where a bug becomes exploitable.

The invariant exploited is determinism: because the same operation sequence
produces the same placement, an attacker can punch holes and fill them to
control where a *victim* object lands. This is what upgrades a memory bug from
probabilistic to reliable, and is the foundation of
[heap grooming / feng shui](heap-grooming-feng-shui.md). It is distinct from
[heap spraying](heap-spray.md), which only stores content widely without
controlling precise layout.

## Walkthrough

A canonical grooming sequence using a controlled alloc/free primitive:

```text
A = alloc(0x80); B = alloc(0x80); C = alloc(0x80); D = alloc(0x80)  # contiguous
free(B); free(D)            # deterministic holes in the 0x80 free-list
victim = alloc(0x80)        # allocator reuses B's slot -> victim adjacent to A,C
```

In a tcache/fastbin-backed allocator the freed chunks form a LIFO list, so the
next same-size `malloc` returns the most-recently-freed slot — letting you
place `victim` exactly where you want it:

```c
void *a = malloc(0x50);
void *b = malloc(0x50);
free(b);                    // b -> tcache[0x50] head
void *v = malloc(0x50);     // v == b : v now sits where b was, next to a
```

Expected behavior: `v` reliably occupies the freed hole, positioning it
adjacent to controlled chunks (set up for an overflow), or overlapping a
still-referenced pointer (set up for [UAF](use-after-free.md) /
[overlapping chunks](overlapping-chunks.md)). The actual corruption primitive
then fires deterministically instead of by luck.

## Detection

- Hardened allocators randomize free-list order (Safe-Linking, freelist
  shuffling) to break determinism.
- Allocator instrumentation / guard pages (Electric Fence, GWP-ASan) make
  adjacency-based grooming probabilistically detectable.

## Mitigation

- Randomized allocation order and per-slab guard pages degrade reliability.
- The shaping itself is not a bug — it is a *building block*; the fix targets
  the corruption it sets up.

## References

- [Heap grooming — Introduction to the Dark Arts (one2bla.me)](https://one2bla.me/the-dark-arts/common-vulnerabilities/heap-grooming.html)
- [Heap — ir0nstone Notes](https://ir0nstone.gitbook.io/notes/binexp/heap)
