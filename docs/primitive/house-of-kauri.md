# House of Kauri

> Confuse the tcache double-free check by changing a freed chunk's size while it sits in a bin, so the duplicate-detection scan runs against the wrong size index.

## Mechanism

!!! note "Invariant abused: the tcache double-free check is indexed by the *current* chunk size"
    On glibc 2.29+ `tcache_entry` carries a `key` field, and `_int_free` guards
    against double frees with two steps: it compares `e->key` against the tcache,
    and if that matches it walks the tcache list **at the size index of the chunk
    being freed** to confirm the chunk is actually present there. The fatal
    assumption is that a chunk's size is stable between its first and second free.
    The size index is recomputed on every free:

    ```c
    size_t tc_idx = csize2tidx (size);   /* derived from the live size field */
    ```

    If an attacker mutates the freed chunk's size header *after* it has entered a
    tcache bin, the second `free()` computes a **different** `tc_idx`. The
    duplicate scan then walks a list the chunk was never inserted into, finds no
    match, and accepts the double free. The chunk ends up linked into two distinct
    tcache bins at once, which yields two separate pointers to the same memory —
    the foundation for tcache poisoning. This is a metadata-confusion bug, not a
    missing check: the check runs, but against the wrong list.

## Walkthrough

Target: glibc 2.31 / ptmalloc2, tested on Ubuntu 20.04. Requires a heap overflow
(or any write) into the size field of an already-freed chunk.

The tcache binning is size-driven. `csize2tidx` maps a chunk size to a bin index,
so two different sizes resolve to two different singly-linked lists in the
`tcache_perthread_struct`.

1. **Populate tcache.** Allocate and free chunks so the bin for the victim size
   already exists and the per-bin counter behaves predictably.

2. **Free the victim once.** Free a chunk of size `S1`. It is inserted at index
   `tidx(S1)`, its `key` field is stamped with the tcache pointer, and its `next`
   field links it into that list.

3. **Corrupt the in-bin size.** Using the overflow on an adjacent live chunk,
   overwrite the freed victim's size header from `S1` to `S2`, where
   `tidx(S2) != tidx(S1)`.

   !!! warning "Footgun: keep the modified size legal"
       `S2` must still pass the index-range derivation (a valid small tcache
       size) or `free()` falls through to a different code path. Pick a size that
       maps cleanly to a *different, valid* tcache bin.

4. **Free the victim again.** `_int_free` now computes `tc_idx = tidx(S2)`. The
   `e->key == tcache` test may match, but the confirming scan walks the list at
   `tidx(S2)` — where the chunk was never inserted — so no duplicate is found and
   the free is accepted. The chunk is now linked into the `S2` bin as well.

5. **Reclaim twice.** Two allocations (one of size `S1`, one of size `S2`) return
   the *same* address. The original writeup demonstrates two allocations both
   returning `0x55fbe22862c0`.

   ??? example "Effect: aliased allocations"
       ```text
       ptr_a = malloc(S1);   // pulled from bin tidx(S1)
       ptr_b = malloc(S2);   // pulled from bin tidx(S2)
       assert(ptr_a == ptr_b);   // same chunk handed out twice
       ```

6. **Escalate.** With two live aliases to one chunk, overwrite the `next`
   (`fd`) pointer to perform tcache poisoning and obtain an arbitrary allocation
   on the next request of that size.

## Detection

- A size field that changes between the first and second free of the same address
  is anomalous; allocator shims that snapshot size at free time can catch it.
- The same physical address appearing in two different tcache bins simultaneously
  is a strong corruption signal under heap-sanitizer tooling.

## Mitigation

- Later hardening that recomputes or pins the tcache index from a trusted source,
  and the broader move to validate `key`/`next` consistency, narrows this window.
- Safe-linking (glibc 2.32+) obfuscates `next` but does not by itself fix the
  size-confusion of the duplicate scan; the primitive's *poisoning* step is what
  safe-linking complicates.

## References

- [House of Kauri — awarau](https://awaraucom.wordpress.com/2020/06/20/house-of-kauri/)
- [houseofkauri.c — Ruia-ruia/Exploits](https://github.com/Ruia-ruia/Exploits/blob/master/houseofkauri.c)
