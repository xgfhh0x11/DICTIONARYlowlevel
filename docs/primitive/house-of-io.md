# House of IO

> Corrupt the `tcache_perthread_struct` itself — the heap-resident array of tcache bin heads — so that its `entries[]` pointers are overwritten with arbitrary, *unmangled* addresses, yielding a clean arbitrary-allocation primitive.

## Mechanism

!!! note "Invariant being abused"
    Each thread's tcache metadata lives in a single heap chunk described by:

    ```c
    typedef struct tcache_perthread_struct {
      uint16_t      counts[TCACHE_MAX_BINS];   /* per-bin chunk count   */
      tcache_entry *entries[TCACHE_MAX_BINS];  /* per-bin freelist head */
    } tcache_perthread_struct;
    ```

    The `entries[]` heads are stored **raw** — unlike the `fd` pointers inside
    chunks, they are *not* run through safe-linking pointer mangling. So whoever
    can write into this struct can set any bin's head to any address; the next
    `malloc()` of that size hands the address straight back. The catch the
    allocator imposes is `counts[i]`: tcache fast paths only pop from a bin when
    its count is non-zero, but the allocator **does not validate the count**, so
    an attacker simply writes a positive count alongside the poisoned entry.

    House of IO's contribution is *how you reach the struct*. The
    `tcache_perthread_struct` is allocated lazily on the thread's **first**
    allocation, so on the main thread it sits at the very base of the heap and is
    normally only reachable by a heap *underflow*. House of IO instead obtains an
    ordinary write/UAF on it.

## Walkthrough

Applies to glibc ≥ 2.26 (tcache introduced); the raw `entries[]` design persists
through 2.34, with safe-linking added to chunk `fd` (not these heads) in 2.32.
Two main avenues:

1. **Underflow variant.** When the `tcache_perthread_struct` is the first chunk
   on the heap, a negative-index / underflow write from the first user chunk
   reaches backward into the struct. Overwrite the target bin's `entries[i]` with
   `target`, and bump `counts[i]` so the allocator believes the bin is non-empty.

2. **Heap-reuse variant (the namesake "IO").** Spawn enough threads that they are
   forced to *share* an arena (when threads outnumber the per-CPU arena cap). A
   secondary thread's `tcache_perthread_struct` is then allocated as an *ordinary
   heap chunk* on the shared arena — no longer pinned to the heap base. Now a
   plain **use-after-free, double-free, or linear buffer overflow** from an
   adjacent main-thread chunk lands on it, removing the need for the rare
   underflow primitive.

3. **Locate the entries slot.** To poison bin index `i` you write past the chunk
   header (`0x10`) and the `counts` array (`0x80` bytes) into `entries[]`. The
   slot for a chunk of size `sz` is at
   `((sz - 0x20) / 0x10) * 8` bytes into `entries[]`.

4. **Write the target.** Store `target` (no mangling, no alignment constraints)
   into that slot and set the matching `counts` entry to a non-zero value.

5. **Reclaim.** `malloc(sz)` pops `entries[i]` and returns `target`. A second
   `malloc(sz)` returns whatever `target` points to next — turn this into a
   write to libc globals, `__free_hook`, a saved object pointer, etc.

??? example "Why the count matters"
    The tcache get path is roughly `if (tcache->counts[tc_idx] > 0) { ... return
    e; }`. With a poisoned `entries[i]` but `counts[i] == 0`, the bin is skipped
    and your address is never returned — always patch both fields together.

!!! warning "Footguns"
    - The heap-reuse variant depends on arena sharing, which only kicks in past
      the `arena_max`/CPU-count threshold; on a single-arena target you are back
      to needing the underflow.
    - `counts` is `uint16_t`; writing 8-byte filler across the counts array to
      reach `entries[]` will set many bin counts non-zero — harmless for the
      target bin but can perturb later allocations.

## Detection

- A `tcache_perthread_struct` whose `entries[]` head points outside the heap
  (into libc/stack) is the defining tell.
- Mismatch between `counts[i]` and the actually-linked freelist length for bin
  `i` indicates tampering.

## Mitigation

- Safe-linking (glibc 2.32) protects chunk `fd` pointers but **not** these struct
  heads, so it does not stop House of IO directly.
- The tcache key/double-free guard (glibc 2.29+) hinders the double-free path
  into the struct but not UAF/overflow writes.
- Allocator builds that store the `tcache_perthread_struct` off-heap, or mangle
  `entries[]`, close the technique; removing the source UAF/overflow removes the
  prerequisite.

## References

- [House of IO — Heap Reuse (Maxwell Dulin)](https://maxwelldulin.com/BlogPost?post=6295828480)
- [shellphish/how2heap — house_of_io.c](https://github.com/shellphish/how2heap/blob/master/glibc_2.35/house_of_io.c)
