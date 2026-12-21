# jemalloc Run header corruption

> Corrupt a run's region bitmap (`regs_mask`/`regs_minelm`) so the allocator "force-uses" a live slot, yielding overlapping allocations.

## Mechanism

!!! note "The invariant being broken"
    A **run** is a set of pages serving regions of a single size class. Its
    `arena_run_t` header (at the run base) holds a `bin` pointer, a free-region
    count, and a **region bitmap** — `regs_mask[]` plus `regs_minelm`, the index of
    the first bitmap element that still has a free bit. The bitmap is the allocator's
    *source of truth* for which region slots are free vs in use. Corrupting it makes
    the allocator hand out a slot that is actually still live — the jemalloc analogue
    of a double-free, but **without any unlink** and without freeing anything.

The result is an **overlapping / "force-used"** allocation: two live pointers to the
same memory, which the attacker uses to desynchronise type or size and convert into
controlled reads/writes via the application's own accessors.

## Walkthrough

High-level, drawn from the public Phrack #68 and Black Hat USA 2012 write-ups:

1. Overflow the last region of run #1 into the header of the adjacent run #2 (the
   most-recently-allocated region is exactly the case that can reach the next run's
   header).
2. Corrupt the bitmap bookkeeping so a *used* slot reads as *free*. Phrack #68
   describes the representative trick: supplying `regs_minelm = -2` makes
   `regs_mask[regs_minelm]` index back onto `regs_minelm` itself, so region-selection
   math returns a pointer offset *backwards* into already-allocated space.
3. The next `malloc()` of run #2's size class returns a pointer aliasing a still-live
   region in run #1.

!!! warning
    The `bin` pointer is a *poor* target (only `bin->reg0_offset` is read, only at
    `free()`, and faking a bin needs extra control), which is why the
    `regs_minelm`/bitmap path is preferred. Exact offsets are intentionally omitted.

## Detection

- Validate `regs_minelm` and free-region counts against the run's legal bounds before
  using them to compute a returned pointer (reject negative / oversized indices).
- Red-zone the region preceding a run header and the header itself; junk-fill freed
  regions so overlap reuse surfaces as corrupted sentinel data.
- Double-allocation detectors / allocation-shadow tracking that flag the same address
  returned twice while still live.

## Mitigation

- Keep run headers/bitmaps **out-of-band** from region data (later jemalloc moves much
  run state out of the contiguous user region).
- Bitmap integrity: bounds-clamp `regs_minelm`, checksum/canary the bitmap, verify the
  computed region pointer falls inside the run.
- Randomise region selection so even a corrupted bitmap yields less predictable
  overlaps.

## References

- [Phrack #68:0x0a — Pseudomonarchia jemallocum (argp & huku)](https://phrack.org/issues/68/10)
- [Exploiting the jemalloc Memory Allocator: Owning Firefox's Heap (Black Hat USA 2012)](https://media.blackhat.com/bh-us-12/Briefings/Argyoudis/BH_US_12_Argyroudis_Exploiting_the_%20jemalloc_Memory_%20Allocator_WP.pdf)
