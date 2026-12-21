# top chunk extension

> Overwriting the top chunk (wilderness) `size` field with an inflated value so the allocator believes it owns far more contiguous memory than it does, enabling oversized allocations that march the top pointer toward an arbitrary address.

## Mechanism

!!! note
    In glibc ptmalloc the **top chunk** (a.k.a. the *wilderness*) is the unallocated tail of
    the arena, tracked by `av->top`; its first words are a normal chunk header whose `size`
    field records how much free space remains. When a request can't be met from bins/fastbins,
    `_int_malloc` carves it from the top: if `request < top->size` it returns a chunk and does
    `av->top = old_top + request` (advancing the wilderness), otherwise it falls back to
    `sysmalloc`/`mmap` to grow the heap.

    The invariant the allocator trusts is that `top->size` honestly bounds the contiguous
    region. **Top chunk extension** breaks it: overwrite `top->size` with a large value (the
    extreme case `-1` → `0xffffffffffffffff`) so the bounds check `request < top->size`
    *always* passes. malloc then never goes to `mmap` and will satisfy an arbitrarily large
    request by simply advancing `av->top`. This is the corruption at the heart of the
    **House of Force**: with `top->size` forged, a single crafted huge request moves `av->top`
    to a target address, and the *next* normal malloc returns a chunk **at that target** —
    an arbitrary allocation/write.

## Walkthrough

Overwrite the top chunk's size field (offset `sizeof(long)` past the top pointer is the
`size` word), as in how2heap's `house_of_force.c`:

```c
/* clobber wilderness size with -1 so malloc never bounds-checks us out */
*(intptr_t *)((char *)ptr_top + sizeof(long)) = -1;   /* top->size = 0xffffffffffffffff */
```

Then size one request so that advancing `av->top` lands exactly on the target:

```c
/* place the next top at `bss_var`; account for the two chunk headers how2heap subtracts */
unsigned long evil_size =
    (unsigned long)bss_var - sizeof(long)*4 - (unsigned long)ptr_top;
malloc(evil_size);          /* advances av->top to bss_var */

char *p = malloc(small);    /* returns a chunk AT bss_var */
strcpy(p, payload);         /* arbitrary write at the target */
```

??? example "Why the subtraction term"
    `new_top = old_top + request`, and the user pointer sits past the chunk header. how2heap
    subtracts `sizeof(long)*4` to compensate for the header of the giant chunk plus the header
    of the chunk that will be handed back at the target, so that the *returned* pointer — not
    the raw top — equals `bss_var`. The exact term (`2*` vs `4*sizeof(long)`) depends on
    alignment/headers in the target; derive it from the observed top address rather than
    trusting a constant.

!!! warning
    You need a **heap leak** to know `old_top` and compute `evil_size`. Also note the
    subtraction is on `unsigned long`, so it wraps: targets *below* the heap are reachable via
    wrap-around, which is how House of Force can hit `.bss`/GOT addresses lower than the heap.

## Detection

- A top chunk whose `size` is not page-aligned at `old_end`, is below `MINSIZE`, or has
  `prev_inuse` clear is corrupt.

## Mitigation

- **glibc ≥ 2.29** added a top-chunk integrity assertion in `sysmalloc` that aborts when the
  wilderness size is insane:

  ```c
  assert ((old_top == initial_top (av) && old_size == 0) ||
          ((unsigned long) (old_size) >= MINSIZE &&
           prev_inuse (old_top) &&
           ((unsigned long) old_end & (pagesize - 1)) == 0));
  ```

  A forged `top->size` of `-1` fails this (not page-aligned, size insane), so the classic
  House of Force is dead on modern glibc — but the underlying primitive (overwriting
  `top->size`) still feeds other heap tricks where the size is grown to a *plausible* value.

## References

- [how2heap/glibc_2.27/house_of_force.c — shellphish/how2heap](https://github.com/shellphish/how2heap/blob/master/glibc_2.27/house_of_force.c)
- [Last orders at the House of Force — GitHub Security Lab](https://securitylab.github.com/resources/last-orders-at-the-house-of-force/)
