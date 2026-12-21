# Shadow (jemalloc heap exploitation framework)

> Debugger plugin by argp & huku (CENSUS) that introspects live jemalloc metadata — arenas, runs, regions, bins, tcaches — to assist heap grooming and exploit development; the successor to `unmask_jemalloc`.

## Mechanism

!!! note
    Shadow is **not** a memory-corruption primitive itself — it is the *visibility
    tooling* that makes jemalloc primitives practical. jemalloc deliberately keeps
    almost no in-line metadata next to user data (no dlmalloc-style size/`fd`/`bk`
    words living inside freed regions), so an attacker cannot simply "read the chunk
    header" to understand heap state. Instead the bookkeeping lives in separate
    structures: **arenas** (allocation pools), **chunks** (large page-aligned spans),
    **runs** (sub-chunk page groups dedicated to one size class), **regions** (the
    individual same-size slots inside a run), **bins** (per-size-class run lists), and
    **tcaches** (per-thread magazines). The "invariant" a defender cares about here is
    that this external metadata accurately mirrors which regions are live versus free.

    Shadow walks these structures from a debugger (gdb / lldb / pykd-WinDbg) and
    reconstructs the picture: which run serves size class *N*, which regions are free,
    where the tcache stacks point. That introspection is what lets an exploit writer
    *deterministically* place a victim object adjacent to an overflow source, predict
    which `free()`/`malloc()` will recycle a region, and confirm a groom worked — the
    same job `pahole`/heap viewers do for ptmalloc, but for jemalloc's split metadata.

## Walkthrough

High-level, from the public CENSUS material. Shadow is loaded into a debugger and
provides commands that parse jemalloc's runtime structures for the target process
(Android libc, Firefox, FreeBSD libc, or standalone jemalloc):

1. **Lineage.** Shadow is a redesign of `unmask_jemalloc`, the Firefox-era jemalloc
   explorer from argp & huku's Phrack 68:10 work, rebuilt with a modular
   driver/engine split so the same core logic runs under gdb, lldb, and pykd/WinDbg.

2. **Enumerate arenas and bins.** Commands dump the arena array and, for each bin,
   the current run and its run-header bitmap so the analyst sees free vs. allocated
   regions per size class.

3. **Inspect runs and regions.** A run viewer shows region size, region count, and
   which slots are free — the data needed to reason about *where the next allocation
   of size N lands*.

4. **Inspect tcaches.** Per-thread cache stacks are dumped so the analyst knows
   whether a `malloc` will be served from the thread magazine or from a run.

5. **Snapshot / diff / search.** Heap snapshots and address-analysis commands let the
   analyst groom, take a "before" picture, trigger app behaviour, and confirm the
   intended adjacency or recycling actually occurred.

??? example "Conceptual use in a groom"
    To exploit an adjacent-region overflow (see
    [../primitive/jemalloc-exploitation.md](jemalloc-exploitation.md)),
    an attacker grooms so the overflow source and a sensitive victim object sit in the
    same run, in adjacent regions. Shadow is used purely to *confirm* layout: it shows
    the run for the relevant size class, which region holds the source, and which
    holds the victim — turning a probabilistic spray into a deterministic placement.
    No struct offsets or gadget chains are part of the tool; it reports allocator
    state.

!!! warning
    Shadow tracks a moving target. jemalloc internals differ substantially across
    versions and forks (Firefox's mozjemalloc, Android's bionic jemalloc, FreeBSD
    libc, upstream standalone). The framework carries version/target-specific parsers;
    output for an unsupported jemalloc build can be misleading.

## Detection

Shadow is an analyst-side tool, so detection focuses on the *exploitation activity it
enables* and on its forensic footprint rather than the plugin itself:

- **Debugger attachment to sensitive processes.** Shadow runs inside gdb/lldb/WinDbg.
  On endpoints, alert on `ptrace`/`PTRACE_ATTACH`, `task_for_pid`, or `DebugActiveProcess`
  against browsers or other jemalloc-backed targets that should never be debugged in
  production.
- **Allocator-anomaly telemetry.** The grooming Shadow assists with shows up as
  unusual same-size-class allocation storms followed by frees — a heap-spray signature
  observable via allocation counters or sampling profilers.
- **Crash signatures.** Failed jemalloc grooms/overflows tend to crash in arena/run
  bookkeeping paths (region recycle, bitmap math) rather than at the corruption site;
  recurring such crashes are an indicator.
- **Hardened-build asserts.** jemalloc compiled with junk-fill / redzones
  (`opt.junk`, debug builds) will fault on use of freed or overflowed regions during
  attacker probing.

## Mitigation

- **Harden jemalloc config.** Enable junk filling (`opt.junk:true`), redzones, and
  page-level guard/quarantine options where available so freed-region reuse and
  adjacent-region overwrites are caught early.
- **Keep jemalloc current.** Newer jemalloc and mozjemalloc add metadata validation
  and randomization that degrade deterministic grooming.
- **Block debugger access in production.** Yama `ptrace_scope`, lack of
  `get-task-allow`, and Windows debug-privilege restrictions prevent live
  introspection of a target by a co-resident attacker.
- **Eliminate the feeding bug class.** Shadow only assists; the actual compromise
  requires a heap overflow, UAF, or double-free into a jemalloc region — fix those.

## References

- [CENSUS/shadow — jemalloc heap exploitation framework (GitHub)](https://github.com/CENSUS/shadow)
- [Pseudomonarchia jemallocum (argp & huku), Phrack 68:0x0a](http://phrack.org/issues/68/10.html)
- [The Shadow over Android — heap exploitation assistance (Infiltrate 2017, CENSUS)](https://census-labs.com/media/shadow-infiltrate-2017.pdf)
- [argp — research index (jemalloc / unmask_jemalloc)](https://argp.github.io/research/)
