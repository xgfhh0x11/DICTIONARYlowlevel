# House of Botcake

> Bypassing tcache's double-free guard by routing a chunk through the unsorted bin, producing overlapping chunks.

## Mechanism

House of Botcake bypasses tcache's double-free detection (the per-entry `key` field added
in glibc 2.29) by routing a chunk through the **unsorted bin** so it can legally re-enter
the tcache while still referenced — producing overlapping chunks and a UAF / arbitrary-write
primitive. The how2heap README frames it as "Bypass double free restriction on tcache. Make
`tcache_dup` great again."

!!! note
    Works from glibc 2.26 (tcache introduction) onward; the maintained example lives in
    `glibc_2.35/house_of_botcake.c`. The trick: a chunk in the unsorted bin is not a tcache
    entry, so the second `free` does not trip the `e->key == tcache` check.

## Walkthrough

The canonical how2heap sequence:

1. Allocate and free **7** chunks of size `0x100` to fill the tcache bin (capacity 7).
2. Allocate `prev` (consolidation candidate) and `a` (victim), plus a small guard chunk
   after `a` so the top chunk doesn't absorb it.
3. `free(a)` — tcache is full, so `a` goes to the unsorted bin.
4. `free(prev)` — `prev` consolidates with `a` into one large unsorted chunk overlapping `a`.
5. `malloc(0x100)` once to pull a chunk out of the tcache, then `free(a)` **again** —
   accepted because `a` is currently an unsorted-bin chunk, not a tcache entry. Now `a` sits
   in both the unsorted bin and the tcache.
6. Allocate the large consolidated chunk; it overlaps the still-tcache'd `a`. Writing
   through the overlap overwrites `a`'s tcache `fd` (next), redirecting a later `malloc` to
   an arbitrary address.

## Mitigation

The technique specifically evades the tcache double-free `key` check (glibc 2.29). On glibc
≥ 2.32, **safe-linking** mangles the tcache/fastbin `fd` (`fd = (chunk_addr >> 12) ^ fd`),
so the overwritten next pointer must be encoded and a heap leak is needed (see
`safe-linking-bypass`); alignment checks add further constraints. Defensive detection:
overlapping live allocations, or a chunk reachable from both unsorted-bin and tcache
traversals.

## References

- [how2heap/glibc_2.35/house_of_botcake.c — shellphish/how2heap](https://github.com/shellphish/how2heap/blob/master/glibc_2.35/house_of_botcake.c)
- [shellphish/how2heap (README technique list)](https://github.com/shellphish/how2heap)
