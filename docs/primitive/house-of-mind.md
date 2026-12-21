# House of Mind

> Corrupt a chunk's `NON_MAIN_ARENA` bit so `free()` resolves a fake arena via `heap_for_ptr()` alignment math, letting the attacker steer allocator writes to chosen memory.

## Mechanism

!!! note "Invariant abused: arena identity is derived from chunk address + a size flag, not authenticated"
    ptmalloc decides which arena owns a chunk purely from metadata it never
    validates against a trusted list. The `NON_MAIN_ARENA` flag (the third bit of
    a chunk's size field) selects between the global `main_arena` and a heap-local
    arena pointer found by masking the chunk address down to a `HEAP_MAX_SIZE`
    boundary:

    ```c
    #define heap_for_ptr(ptr) \
      ((heap_info *) ((unsigned long) (ptr) & ~(HEAP_MAX_SIZE - 1)))

    #define arena_for_chunk(ptr) \
      (chunk_non_main_arena (ptr) ? heap_for_ptr (ptr)->ar_ptr : &main_arena)
    ```

    If the attacker sets `NON_MAIN_ARENA` on a chunk and controls the memory at
    the `HEAP_MAX_SIZE`-aligned address below it, then `heap_for_ptr(ptr)->ar_ptr`
    reads an attacker-chosen arena pointer. `free()` then operates on a fully
    forged `malloc_state`. Because arena selection is *computed*, not checked
    against the real arena registry, the entire free path can be redirected.

## Walkthrough

Origin: Phantasmal Phantasmagoria, *The Malloc Maleficarum* (2005). The original
GOT-overwrite form was patched (unsorted-bin validation, ~glibc 2.11). The
**fastbin variant** (revived by Maxwell Dulin) survives across versions as a
write-where primitive and is the practical form today.

The fastbin variant gives a WRITE-WHERE: `free()` of a fastbin-sized chunk writes
that chunk's address into `fake_arena->fastbinsY[idx]`. The attacker controls the
*location* written to (by placing the fake arena), but the *value* is the freed
chunk's address (tunable by freeing chunks at different heap offsets).

1. **Heap feng shui for alignment.** Spray allocations so that a controllable
   region sits at a `HEAP_MAX_SIZE`-aligned address (the writeup measured
   `HEAP_MAX_SIZE` empirically and notes ~`0x2000000`–`0x4000000` of churn to land
   the alignment on 64-bit Ubuntu). `heap_for_ptr()` will mask the victim chunk
   down to this base.

2. **Forge `heap_info` + fake arena.** At the aligned base, write a `heap_info`
   whose `ar_ptr` points at your fake `malloc_state`. In the fake arena, set:
   - the `fastbinsY` array at the right struct offset (0x8 in 2.23; 0x10 in 2.27+
     because `have_fastchunks` was added), and
   - `system_mem` large enough to pass the next-size sanity check
     (offset ~0x880 in 2.23 / ~0x888 in 2.29).

3. **Aim the write.** The destination is
   `fake_arena + fastbinsY_offset + (fastbin_index * 8)`. To land a write at a
   target address `T` with a given chunk size, set the fake arena base so those
   offsets add back up to `T` (e.g. 2.23, 0x30 chunk, target `0x5555554444` →
   arena at `0x5555554444 - 8 - 8`).

   !!! warning "Footgun: the overflown chunk must live in the main arena"
       Non-main arenas enforce a size cap, so the corrupted fastbin chunk itself
       must belong to `main_arena`; only its *forged* `NON_MAIN_ARENA` bit
       redirects resolution. On glibc 2.26+ the relevant tcache bin must be full
       so the chunk takes the fastbin path rather than tcache.

4. **Corrupt the chunk.** Set the `NON_MAIN_ARENA` bit in the target chunk's size
   field (a single-byte overflow suffices). The next chunk's size must satisfy
   `0x10 <= size < arena->system_mem` to clear the fastbin sanity check — which is
   why `system_mem` was forged large in the fake arena.

5. **Trigger the write.** `free()` the corrupted chunk. `arena_for_chunk()` routes
   to the fake arena; `_int_free` inserts the chunk pointer into
   `fake_arena->fastbinsY[idx]`, i.e. writes a heap pointer to the chosen target.

   ??? example "Primitive summary"
       ```text
       controlled: WHERE  (address = fake_arena + fastbin offset)
       value:      freed chunk address (tune by freeing different chunks)
       => overwrite a function pointer / adjacent metadata with a heap pointer
       ```

## Detection

- A freed chunk whose `NON_MAIN_ARENA` bit is set but whose aligned `heap_info`
  does not correspond to a real registered arena is inconsistent.
- Writes into memory the allocator believes is `fastbinsY` but that lies outside
  any known arena are catchable by allocator instrumentation.

## Mitigation

- The original unsorted-bin form was killed by glibc ~2.11 validation.
- Fastbin size sanity (`<= 0x10` / `>= system_mem`) constrains but does not stop
  the fastbin variant once a fake arena with a large `system_mem` is supplied.
- tcache (2.26+) interposes for small sizes, so the attacker must first exhaust
  the matching tcache bin to reach the fastbin path.

## References

- [House of Mind — Fastbin Variant Revived (Maxwell Dulin)](https://maxwelldulin.com/BlogPost/House-of-Mind-Fastbin-Variant-Revived)
- [Heap overflow using Malloc Maleficarum (sploitF-U-N)](https://sploitfun.wordpress.com/2015/03/04/heap-overflow-using-malloc-maleficarum/)
- [Add house of mind - fastbin variant (how2heap PR #136)](https://github.com/shellphish/how2heap/pull/136)
