# House of Gods

> Arena-hijack technique for glibc < 2.27: corrupt `main_arena.next` and the arena bookkeeping so that `thread_arena` is repointed at a fully attacker-controlled fake arena, granting near-total control of allocator behaviour within ~8 allocations.

## Mechanism

!!! note "Invariant being abused"
    ptmalloc keeps arenas in a circular singly-linked list rooted at
    `main_arena`, chained through `malloc_state.next`, with a global `narenas`
    counter capped by `arena_max`. When a thread needs an arena and the limit is
    reached, `reused_arena()` walks the `next` list and *adopts* an existing
    arena, assigning it to the per-thread `thread_arena` symbol — **without ever
    re-validating that the `malloc_state` it picks is a genuine arena.** House of
    Gods forges a fake `malloc_state`, splices it into the `next` ring, and then
    drives the reuse logic so the main thread adopts the fake arena.

    The hard part is editing `main_arena` itself. House of Gods solves it with a
    **binmap attack**: it manufactures an unsorted-bin layout so that a fake
    chunk overlaps the `binmap` field inside `main_arena` (offset `0x850`),
    letting a single write-after-free on an unsorted chunk land *inside* the
    arena struct. From there it patches `main_arena.next` (offset `0x868`) to the
    fake arena and tampers with `system_mem` so subsequent size sanity checks on
    the forged arena pass. Because none of this is re-checked at arena-reuse
    time, the forged arena becomes the live one.

## Walkthrough

Applies to glibc < 2.27 (demonstrated 2.23–2.26). Prerequisites: a heap leak, a
libc leak, control of the first ~5 quadwords of a chunk's user data, and a
single write-after-free on an unsorted chunk. The published exploit hijacks the
arena in **8 allocations** and drops a shell after **10**.

1. **Layout.** Allocate a small chunk plus several fastbin-sized chunks to set
   up the heap. The fast chunks will later supply forged size/`bk` fields for
   the binmap chunk.

2. **Prime the unsorted bin.** Free the small chunk into the unsorted bin, then
   make an intermediate allocation so the allocator begins binning it.

3. **Binmap attack (WAF).** Use the single write-after-free on the unsorted
   chunk to redirect the unsorted-bin link toward a fake chunk that overlaps the
   `binmap` region of `main_arena`. Forge valid size fields and `bk` pointers
   for that chunk using the previously staged fast chunks.

4. **Allocate the binmap chunk.** Servicing a request returns the binmap-chunk,
   i.e. a pointer *inside* `main_arena`. Writing through it now edits arena
   fields directly.

5. **Unsorted-bin attack on `narenas`.** Run a classic unsorted-bin attack so
   the bogus `bck->fd = bin` write lands on the `narenas` counter, pushing it
   past `arena_max` so the allocator believes the arena limit is exhausted and
   will *reuse* an arena instead of creating one.

6. **Install the fake arena.** Set `main_arena.next` to the address of a fully
   attacker-controlled fake `malloc_state`, and fix up `system_mem` so the
   forged arena survives size checks.

7. **Force adoption.** Trigger two `reused_arena()` calls (e.g. via oversized
   allocation requests). `thread_arena` is now reassigned to the fake arena.

8. **Profit.** With the live arena under control, the fastbin/top-chunk pointers
   in the fake `malloc_state` give an arbitrary-allocation primitive; two more
   allocations turn that into a controlled write and a shell.

!!! warning "Footguns"
    - The binmap chunk's forged size must produce a *valid* binmap index or the
      sort logic aborts; the fast-chunk staging in step 1 exists precisely to
      satisfy those constraints.
    - This is a pre-tcache technique. From glibc 2.27 the tcache short-circuits
      the allocation paths the attack depends on and `reused_arena()` behaviour
      differs, so House of Gods does **not** transplant directly to modern libc.

## Detection

- A `thread_arena` (or the live arena pointer) pointing at the heap rather than
  into libc's `main_arena` region is the defining anomaly.
- `narenas` exceeding `arena_max`, or a `main_arena.next` link that leaves the
  libc arena pool, are strong integrity-checker signals.

## Mitigation

- glibc ≥ 2.27 (tcache) structurally breaks the chain; later unsorted-bin
  hardening (`bck->fd != victim` check, 2.28) removes the `narenas` write.
- Validating that a reused `malloc_state` actually resides in known arena memory
  would close the adoption step.

## References

- [House of Gods — how2heap (mintlify mirror)](https://www.mintlify.com/shellphish/how2heap/techniques/house/house-of-gods)
- [Milo-D/house-of-gods — paper and exploit](https://github.com/Milo-D/house-of-gods)
- [shellphish/how2heap — glibc_2.24/house_of_gods.c](https://github.com/shellphish/how2heap/blob/master/glibc_2.24/house_of_gods.c)
