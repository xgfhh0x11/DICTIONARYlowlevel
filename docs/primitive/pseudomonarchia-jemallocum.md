# Pseudomonarchia jemallocum

> Phrack 68:10 by argp & huku — the foundational study of jemalloc internals and how its run/chunk/region metadata is corrupted, since jemalloc has no classic unlink/frontlink to abuse.

## Mechanism

"Pseudomonarchia jemallocum" ("the false kingdom of jemalloc") maps jemalloc's
hierarchy and shows why its exploitation differs from ptmalloc. jemalloc lays memory out
as **arenas** (`arena_t`, per-thread to cut lock contention) holding **chunks**
(`arena_chunk_t`, large aligned regions) subdivided into **runs** (`arena_run_t`) of
equal-size **regions** organized by **bins** (`arena_bin_t`), with thread-local
**tcache/magazines** (`tcache_t`/`mag_t`) caching free regions.

!!! note
    jemalloc deliberately keeps allocation metadata *out of band* and uses no inline
    boundary tags, "unlinking", or "frontlinking" — so the ptmalloc-style unlink write
    primitive does not exist. The boundary instead falls via two routes the paper
    formalizes: (1) **adjacent-region corruption** — same-size regions sit contiguously
    with no inline metadata between them, so an overflow walks straight into a victim
    object (e.g. a C++ vptr); and (2) **metadata corruption** — overwriting a run
    header's `regs_minelm` / region bitmap forces `malloc` to hand back a region that
    is *already* live, or overflowing across arena-chunk headers. The exploitation
    goal is to *force malloc to return an already-initialized region*, not to obtain a
    direct arbitrary write.

## Walkthrough

High-level approach from the article:

1. Apply Heap Feng Shui to arrange predictable runs of a chosen size class, controlling
   allocation order via strategic frees ([heap-grooming-feng-shui.md](heap-grooming-feng-shui.md)).
2. Use an overflow to corrupt either an adjacent same-size region or a run header's
   region-allocation bitmap:

   ```text
   // conceptual: clobber the run-header bookkeeping so the next malloc
   // reissues a region that is still in use elsewhere
   run_header->regs_minelm / bitmap  <-  attacker value
   ```
3. Trigger an allocation that now aliases a live object, giving a controlled overlap to
   read or rewrite sensitive fields (vtables, lengths, pointers).

??? example "Why no unlink"
    The paper stresses jemalloc "does not implement concepts like 'unlinking' or
    'frontlinking'", so techniques pivot on forcing reissue of initialized memory rather
    than tricking a linked-list write — a theme later jemalloc work builds on.

!!! warning
    Offsets/field layouts are jemalloc-version- and build-specific (standalone,
    FreeBSD, Firefox, Android variants differ); the 2012 paper documents the model, not
    a portable offset table. See [jemalloc-exploitation.md](jemalloc-exploitation.md)
    and the later case study [a-tale-of-two-jemallocs-exploiting-vlc.md](a-tale-of-two-jemallocs-exploiting-vlc.md).

## Detection

- Crashes inside `arena_run_*` / `arena_bin_*` paths, or `malloc` returning a pointer
  that aliases a still-referenced object (double-issued region).
- ASan/heap fuzzing surfacing the adjacent-region overflow that feeds the technique.
- jemalloc debug builds (`--enable-debug`, redzones/junk-fill) flag corrupted runs.

## Mitigation

- Use a current jemalloc with hardening (junk filling, redzones, pointer/size sanity)
  and keep size-class metadata integrity checks enabled where available.
- Build security-sensitive code with ASan in testing; fix the root overflow/UAF.
- Avoid co-locating attacker-influenced buffers with sensitive objects in the same
  size class (allocator isolation / partitioning).

## References

- [Phrack 68:10 - Pseudomonarchia jemallocum (argp & huku)](http://phrack.org/issues/68/10.html)
- [jemalloc (jemalloc.net)](https://jemalloc.net/)
