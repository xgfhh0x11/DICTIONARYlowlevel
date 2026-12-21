# jemalloc Chunk metadata corruption

> Overflow out of a region to corrupt chunk-level bookkeeping (or an adjacent region) so the allocator hands back overlapping memory.

## Mechanism

!!! note "The invariant being broken"
    jemalloc carves virtual memory into large, equally-sized, aligned **chunks**
    (classically 1 MB in Firefox's *mozjemalloc*, 2 MB in FreeBSD libc, up to ~4 MB
    standalone). Each chunk begins with an `arena_chunk_t` header holding a
    back-pointer to its owning `arena_t` and a **chunk map** that records the state
    of every page-sized unit and how pages group into *runs*. The allocator
    **trusts** this bookkeeping to decide which pages/runs are free. The boundary
    crossed is *user data → allocator metadata*: a linear overflow out of the last
    region of a run can reach the chunk map (or an adjacent arena's
    `arena_chunk_t`), making the allocator describe in-use space as free.

The far more common variant is **adjacent-region overflow**: same-size-class regions
sit contiguously inside a run with *no inline metadata between them*, so an overflow
writes directly into a neighbouring object (vtable pointer, length field, function
pointer). jemalloc deliberately does **not** use dlmalloc-style `unlink`/`frontlink`,
so there is no write-4-anywhere from freelist surgery — the goal is to make a later
`malloc()` *return a pointer into already-live or attacker-chosen memory*.

## Walkthrough

High-level, drawn from the public Phrack #68 and Black Hat USA 2012 write-ups:

1. **Groom ("Heap Feng Shui")** so same-size-class regions are placed adjacent on a
   run; position a chosen victim object immediately after the vulnerable one.
2. For the simple case, overflow the vulnerable region into the victim — directly
   corrupting its fields. This is the dominant, most reliable path.
3. For the chunk-header path: drive allocations so the target spins up a *new*
   arena/chunk, then overflow the last region of the bordering arena to corrupt the
   new chunk's housekeeping. Per the whitepaper, a later `free()` then alters state
   so a subsequent `malloc()` returns a region pointing into already-allocated space
   (an **overlapping allocation**).

??? example "Conceptual layout"
    `[ run: regionA | regionB(victim) ] ... [ arena_chunk_t header | chunk map ]`
    An overflow from `regionA` reaches `regionB`; a larger/cross-run overflow reaches
    the header/map. No exact offsets are needed to understand the class.

## Detection

- Heap canaries / red-zones between regions and around chunk headers; jemalloc's own
  debug junk-fill and red-zone builds; ASan / HWASan in test pipelines.
- Guard pages at chunk/arena boundaries convert overflow-into-metadata into a fault.
- On hardened builds, sanity-check `arena_chunk_t` invariants (arena back-pointer
  resolves to a registered arena; chunk-map indices within legal page range).

## Mitigation

- Keep chunk/run metadata **out-of-line**, away from user regions, so a contiguous
  overflow cannot reach it (the separation modern allocators favour).
- Randomise chunk base placement (ASLR) to defeat the deterministic grooming the
  technique depends on.
- Per-size-class / type isolation so attacker-controlled and security-critical
  objects never share a run.

## References

- [Phrack #68:0x0a — Pseudomonarchia jemallocum (argp & huku)](https://phrack.org/issues/68/10)
- [Exploiting the jemalloc Memory Allocator: Owning Firefox's Heap (Black Hat USA 2012)](https://media.blackhat.com/bh-us-12/Briefings/Argyoudis/BH_US_12_Argyroudis_Exploiting_the_%20jemalloc_Memory_%20Allocator_WP.pdf)
- [MMS Exploit Part 3: Constructing the Memory Corruption Primitives — Project Zero](https://projectzero.google/2020/07/mms-exploit-part-3-constructing-primitives.html)
