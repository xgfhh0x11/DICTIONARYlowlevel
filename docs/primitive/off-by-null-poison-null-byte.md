# Off-by-NULL / poison null byte

> A single NULL-byte overflow into the next chunk's size clears its low byte (and the prev_inuse bit), tricking glibc into backward-consolidating over a live chunk to create overlaps.

## Mechanism

Many string routines write one byte too many — the terminating `'\0'`. When that
byte lands on the least-significant byte of the *next* heap chunk's `size` field, it
shrinks the size and, crucially, clears the `PREV_INUSE` (low) bit. The allocator now
believes the chunk *before* it is free. On a subsequent `free()`, glibc tries to
backward-consolidate using the `prev_size` field at the front of the chunk — a field
the attacker controls — so it unlinks and merges a region that still overlaps a live
allocation.

!!! note
    The single-byte write only flips one bit's worth of metadata, but it is enough
    to break glibc's "a chunk in use is bounded by its neighbours' inuse bits"
    invariant. In how2heap's `poison_null_byte`, the off-by-one writes
    `((char *)victim2)[-8] = '\0';`, clearing the victim's size byte. A fake size
    `0x501` is staged inside `prev` so that, after the poison, the chunk's recorded
    size and the next chunk's `prev_size` (set to `0x500`) agree — passing glibc's
    consistency check. Freeing then consolidates backward and produces overlapping
    chunks, giving arbitrary read/write over the still-allocated `prev2`. This is the
    metadata-only cousin of `house-of-einherjar` (which needs a full pointer, not
    just a NULL byte).

## Walkthrough

The canonical reference is how2heap's `poison_null_byte.c`:

```c
// off-by-one NULL overflow: clear the low byte of victim's size field
((char *)victim2)[-8] = '\0';   // size 0x511 -> 0x500, PREV_INUSE cleared
// a fake size (0x501) was pre-placed and the next chunk's prev_size set to 0x500
free(victim);                   // backward consolidation over a live chunk
```

??? example "Build and run how2heap"
    ```
    $ git clone https://github.com/shellphish/how2heap
    $ cd how2heap/glibc_2.31
    $ make poison_null_byte
    $ ./poison_null_byte
    ...
    Now we malloc a chunk... it overlaps with prev2 (overlapping chunks)
    Overlapping succeeded: we can now edit prev2 through a different pointer
    ```

    The exact "fake size" constants depend on the glibc version targeted; the
    `glibc_2.31` and later variants in how2heap adjust them to satisfy the
    `prev_size`-vs-`size` and unlink checks of that release.

!!! warning
    The off-by-one must hit the size field's low byte, so heap layout/alignment must
    place `victim2` exactly `0x10` after the overflowing buffer. Newer glibc added
    checks (`corrupted size vs. prev_size`, tcache `key`, and `unlink` integrity)
    that the technique must be tuned around — a stale how2heap constant from one
    glibc version will simply abort with `malloc_printerr` on another.

## Detection

- glibc's own `malloc_printerr` checks ("corrupted size vs. prev_size",
  "free(): invalid next size") abort many naive attempts.
- ASan reports the original off-by-one as a `heap-buffer-overflow` of size 1.
- Audit string handling for `len + 1` writes into `len`-sized buffers and for
  `strcpy`/`strcat` lacking a reserved NUL byte.

## Mitigation

- Size buffers to include the terminator; prefer `strlcpy`/`snprintf` with correct
  bounds. Treating the underlying off-by-one is the root fix.
- Build with `_FORTIFY_SOURCE=2/3` and ASan in testing to catch the 1-byte write.
- Up-to-date glibc adds `prev_size`/`size` consistency and `unlink` checks that
  raise the bar for turning the poison into overlapping chunks.

## References

- [how2heap: poison_null_byte.c (shellphish)](https://github.com/shellphish/how2heap/blob/master/glibc_2.31/poison_null_byte.c)
- [CWE-193: Off-by-one Error](https://cwe.mitre.org/data/definitions/193.html)
