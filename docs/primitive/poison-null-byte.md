# Poison Null Byte

> An off-by-one NULL write clears the low byte of the adjacent chunk's size (and its PREV_INUSE bit), letting glibc backward-consolidate over a live chunk to forge overlapping allocations.

## Mechanism

Many string routines write one byte too many — a terminating `'\0'`. When that byte
lands on the least-significant byte of the *next* heap chunk's `size` field, two things
happen: the recorded size shrinks, and the low `PREV_INUSE` bit is cleared. ptmalloc now
believes the preceding chunk is free. On a later `free()`, glibc reads the front-placed
`prev_size` field — which the attacker has staged — and backward-consolidates, merging
and unlinking a region that still overlaps a live allocation.

!!! note
    A single NULL byte flips only one bit's worth of metadata, yet it breaks the
    invariant that *a chunk in use is bounded by its neighbours' inuse bits*. The
    attacker pre-places a fake size so that, after the poison, the chunk's recorded
    `size` and the next chunk's `prev_size` agree, satisfying glibc's
    `size == prev_size(next_chunk)` consistency check. Consolidation then yields
    overlapping chunks and arbitrary read/write of a still-allocated object. This is the
    metadata-only cousin of [house-of-einherjar.md](house-of-einherjar.md), which needs
    a full controlled pointer rather than just a NULL byte. See the sibling entry
    [off-by-null-poison-null-byte.md](off-by-null-poison-null-byte.md).

## Walkthrough

The canonical reference is shellphish how2heap's `poison_null_byte.c`:

```c
// fake size 0x501 pre-placed; next chunk's prev_size set to 0x500 to
// pass the size==prev_size(next_chunk) check
((char *)victim2)[-8] = '\0';   // size 0x510 -> 0x500, PREV_INUSE cleared
free(victim);                   // backward consolidation over a live chunk
```

The exploit also overwrites a freed chunk's `bck` toward the fake chunk before
triggering consolidation, so that the unlink path resolves to attacker metadata. The
end state is a chunk that overlaps the original `prev` region, reachable through two
different pointers.

??? example "Build and run how2heap"
    ```
    $ git clone https://github.com/shellphish/how2heap
    $ cd how2heap/glibc_2.31
    $ make poison_null_byte
    $ ./poison_null_byte
    ...
    Overlapping succeeded: we can now edit prev2 through a different pointer
    ```

    The fake-size constants are version-specific; how2heap maintains per-glibc
    variants that re-tune them to satisfy that release's `prev_size`/`size` and
    `unlink` checks.

!!! warning
    The off-by-one must hit the size field's low byte, so layout/alignment must place
    `victim2` exactly `0x10` after the overflowing buffer. Newer glibc checks
    ("corrupted size vs. prev_size", tcache `key`, unlink integrity) abort stale
    constants from another glibc version.

## Detection

- glibc `malloc_printerr` aborts ("corrupted size vs. prev_size", "free(): invalid
  next size") catch many naive attempts.
- ASan reports the original off-by-one as a 1-byte `heap-buffer-overflow`.
- Audit string handling for `len + 1` writes into `len`-sized buffers and for
  `strcpy`/`strcat` without a reserved NUL slot.

## Mitigation

- Size buffers to include the terminator; prefer `strlcpy`/`snprintf` with correct
  bounds — treating the off-by-one is the root fix.
- Build with `_FORTIFY_SOURCE=2/3` and run ASan in testing to catch the 1-byte write.
- Up-to-date glibc adds `prev_size`/`size` consistency and `unlink` checks that raise
  the bar for turning the poison into overlapping chunks.

## References

- [how2heap: poison_null_byte.c (shellphish)](https://github.com/shellphish/how2heap/blob/master/glibc_2.31/poison_null_byte.c)
- [CWE-193: Off-by-one Error](https://cwe.mitre.org/data/definitions/193.html)
