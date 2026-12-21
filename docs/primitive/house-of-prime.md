# House of Prime

> Corrupt the allocator's `max_fast` / arena bookkeeping so that arbitrarily large freed chunks are mis-sorted into the fastbins, yielding a controlled write.

## Mechanism

!!! note "Invariant abused"
    `_int_free` decides whether a freed chunk belongs in a fastbin by comparing its size against the per-arena `max_fast` watermark (called `global_max_fast` in later glibc). The fastbin **index** for a size is computed by an unchecked arithmetic expression of the form `fastbin_index(sz)`; the allocator trusts that `sz` was already range-checked against `max_fast`. House of Prime breaks that assumption from two directions: (1) it raises `max_fast` to a huge value so that large chunks qualify as fastbins, and (2) it supplies a crafted size whose `fastbin_index` *underflows* / lands at an attacker-chosen offset from the start of the `fastbinsY[]` array inside the arena. Because the fastbin singly-linked insert writes the freed chunk's address into `fastbinsY[idx]` with no further validation, controlling `idx` turns a `free()` into a near-arbitrary write of a heap pointer. In the original Maleficarum form the second stage then overwrites the arena pointer (`arena_key` / `mp_`-adjacent state), so subsequent allocations are serviced from a fully attacker-controlled fake arena.

This is the oldest of the "House of" family: it was published by *Phantasmal Phantasmagoria* in **The Malloc Maleficarum** (2005) as a successor to Solar Designer's original `unlink()` technique, and it targets the pre-tcache, pre-hardening ptmalloc found in **glibc < 2.4**.

## Walkthrough

The classic two-step formulation:

1. **Inflate `max_fast`.** Using a heap overflow into an adjacent chunk's size field (or any write that reaches arena state), set `max_fast` to a large value. After this, freeing a chunk far larger than the normal 0x40–0x80 fastbin ceiling still routes it through the fastbin path instead of the unsorted bin.

2. **Pick a malicious size to control the index.** The fastbin index is derived from the chunk size. By freeing a chunk whose size produces an out-of-range / underflowed index, the freed chunk's address is written to `&fastbinsY[0] + offset`, i.e. into arena fields *before* the real fastbin array. The chosen offset lands on the arena's own metadata.

```c
/* conceptual — pre-2.4 ptmalloc, NOT runnable on modern glibc */
/* step 1: overflow neighbour size so max_fast becomes huge */
victim->size = CRAFTED_SIZE;        /* size chosen so fastbin_index(size) is OOB */
free(victim);                       /* writes &victim into arena at a controlled offset */
/* step 2: overwrite arena_key -> next malloc uses a fake arena we own */
```

3. **Hijack the arena.** With the arena pointer (or its key) overwritten, the next `malloc()` consults attacker-controlled `top`, `last_remainder`, and bin pointers, so the allocator returns a pointer of the attacker's choosing — a write-what-where suitable for clobbering a saved return address, a GOT entry, or a function pointer.

!!! warning "Largely historical"
    House of Prime does **not** apply to modern glibc. Since glibc 2.4+, `_int_free` performs `chunksize(p) <= 2*SIZE_SZ` and "size too large" sanity checks, `max_fast` was renamed `global_max_fast` and hardened, and fastbin insertion gained the `fd` / size validation later (`malloc(): invalid next size`, double-free check, etc.). Treat this technique as a conceptual ancestor of later `global_max_fast` corruption primitives (e.g. House of Corrosion), not as a drop-in modern exploit.

??? example "Why later primitives revisit `global_max_fast`"
    The idea that a corrupted `global_max_fast` makes *large* allocations eligible for the fastbin path (whose insertion is comparatively weakly checked) survives in modern research. House of Corrosion, for instance, directs an unsorted-bin attack at `global_max_fast` and then uses fastbin frees of large chunks as a relative write primitive — a direct descendant of the House of Prime insight.

## Detection

- A `free()` of a chunk far larger than `global_max_fast` reaching the fastbin code path is anomalous; heap-sanitizing allocators and ASAN/`MALLOC_CHECK_` flag the corrupted size.
- Arena pointers diverging from `&main_arena` for the main thread is a strong tamper signal.

## Mitigation

- glibc 2.4+ size/index sanity checks in `_int_free` and `_int_malloc`.
- `global_max_fast` is not normally writable via legitimate paths; later glibc adds fastbin `fd` and "invalid next size" checks.
- Modern tcache front-end intercepts most small frees before the fastbin path is reached.

## References

- [The Malloc Maleficarum (Phantasmal Phantasmagoria, 2005) — Bugtraq archive](https://seclists.org/bugtraq/2005/Oct/118)
- [Overview of GLIBC heap exploitation techniques — 0x434b.dev](https://0x434b.dev/overview-of-glibc-heap-exploitation-techniques/)
- [House of Corrosion (CptGibbon) — descendant global_max_fast technique](https://github.com/CptGibbon/House-of-Corrosion)
