# global_max_fast overwrite

> Overwrite ptmalloc's `global_max_fast` threshold with a huge value so large `free()`s become fastbin inserts indexed out of bounds, producing a near-arbitrary pointer write.

## Mechanism

!!! note
    `global_max_fast` is the size threshold that decides whether a freed chunk is
    placed in a fastbin. `free()` checks `chunksize(p) <= global_max_fast` and, if so,
    computes a bin slot with `fastbin_index(size)` and links the chunk in. The
    security boundary is that this index is only ever expected to land inside the
    small fastbin array. Overwriting `global_max_fast` with a very large value (often
    via an unsorted-bin attack that writes a `main_arena` address into it) makes
    *large* frees qualify as fastbin inserts. Because `fastbin_index(size)` is
    derived directly from the (now huge) size with no upper-bound recheck, the
    computed slot lands far **past** the real fastbin array — so `free()` writes the
    freed chunk's address into an attacker-chosen quadword relative to the fastbin
    base (House of Corrosion's first primitive).

## Walkthrough

Conceptual recipe (from House of Corrosion):

1. Get an unsorted-bin (or equivalent) write; partially overwrite a victim chunk's
   `bk` so unlinking writes a `main_arena` pointer into `&global_max_fast` (often a
   few ASLR bits of guess to bridge the gap).
2. With `global_max_fast` now huge, choose a chunk whose `size`, fed to
   `fastbin_index`, maps to the desired out-of-array offset.
3. `free()` that chunk → its address is written into the target quadword.
4. Repeat with chosen sizes to plant a fake fastbin pointer near an arbitrary
   target (e.g. into libc data that is later dereferenced).

```text
target_offset ≈ fastbin_index(forged_size)   /* deliberately out of the fastbin array */
free(chunk_of_forged_size)  →  *target = &chunk
```

!!! warning
    The exact `fastbin_index` macro and array layout live in glibc `malloc/malloc.c`
    and shift across versions; verify offsets per target libc.

## Detection

- Assert `global_max_fast` stays at its legitimate small default (`DEFAULT_MXFAST`);
  any large value is anomalous.
- Instrumented/debug malloc bounds-checking `fastbin_index(size)` against the real
  array length.
- Unsorted-bin `bk` partial overwrites pointing at `&global_max_fast`.

## Mitigation

- Modern glibc `free()` size sanity checks and tcache/fastbin integrity hardening.
- ASLR raises the cost of the partial-pointer guess.
- Hardened allocators with bounded bin indices and pointer mangling of fastbin `fd`.

## References

- [House of Corrosion — README (CptGibbon)](https://github.com/CptGibbon/House-of-Corrosion/blob/master/README.md)
- [how2heap — README (shellphish)](https://github.com/shellphish/how2heap/blob/master/README.md)
