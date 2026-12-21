# House of Force

> Overwriting the top chunk (wilderness) size with a huge value so a crafted large request moves the top pointer to an arbitrary address.

## Mechanism

House of Force overwrites the **top chunk (wilderness) `size`** with a huge value
(typically `-1` → `0xffffffffffffffff`) so malloc never falls back to `mmap` and believes
unbounded contiguous memory exists. A single crafted large request then advances the top
pointer to an arbitrary address; the subsequent normal malloc returns a chunk **at the
attacker's target**, yielding an arbitrary allocation/write.

!!! note
    Origin: "The Malloc Maleficarum" (2005), Phantasmal Phantasmagoria. Demonstrated in
    shellphish how2heap (e.g. `glibc_2.27/house_of_force.c`). The subtraction is on
    `unsigned long`, so wrap-around lets top be positioned anywhere.

## Walkthrough

After clobbering `top->size = 0xffffffffffffffff`, request:

```c
/* move av->top to land at `dest`; how2heap accounts for two chunk headers */
size_t evil_size = (size_t)dest - (size_t)old_top - 4*sizeof(long);
malloc(evil_size);     // advances top to dest
char *ptr = malloc(small);   // returns a chunk at dest
strcpy(ptr, payload);  // arbitrary write at the target (e.g. a .bss var)
```

A heap leak is needed to know `old_top` and compute `evil_size`.

!!! warning
    The exact header term (`2*` vs `4*sizeof(long)`) depends on alignment/headers in the
    target; derive it from the observed top address.

## Mitigation

**Killed in glibc 2.29** (commit `30a17d8c…`) by a top-chunk integrity assert in
`sysmalloc`:

```c
assert ((old_top == initial_top (av) && old_size == 0) ||
        ((unsigned long) (old_size) >= MINSIZE &&
         prev_inuse (old_top) &&
         ((unsigned long) old_end & (pagesize - 1)) == 0));
```

A forged `top->size` of `-1` fails this (not page-aligned at `old_end`, size insane),
aborting the process. The technique also still requires the ability to overflow into
`top->size` (see `top-chunk-extension`, `heap-buffer-overflow`).

## References

- [how2heap/glibc_2.27/house_of_force.c — shellphish/how2heap](https://github.com/shellphish/how2heap/blob/master/glibc_2.27/house_of_force.c)
- [Last orders at the House of Force — GitHub Security Lab](https://securitylab.github.com/resources/last-orders-at-the-house-of-force/)
