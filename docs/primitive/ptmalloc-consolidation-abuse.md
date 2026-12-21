# ptmalloc consolidation abuse

> Forcing glibc's `malloc_consolidate()` to merge fastbin chunks into the unsorted bin (or top) at an attacker-chosen moment, breaking fastbin invariants to set up double-frees, overlaps, or libc leaks.

## Mechanism

glibc's ptmalloc keeps recently freed small chunks in singly-linked **fastbins**
for speed, deferring their coalescing. `malloc_consolidate()` is the routine that
later flushes those deferred fastbins: it walks each fastbin, and for every chunk
clears the in-use bit, merges it backward/forward with adjacent free chunks, and
moves the result into the doubly-linked **unsorted bin** (or merges it into the
top chunk). After it runs, the fastbinY array entry is reset to `NULL`.

!!! note
    The exploitable property is **when** consolidation fires, not just what it
    does. A chunk's accounting changes the instant it is consolidated: it
    transitions from "in a fastbin, in-use bit set, singly linked" to "in the
    unsorted bin, free, doubly linked." Code that froze a pointer or a free-list
    assumption *before* consolidation is now wrong. `malloc_consolidate()` is
    triggered (per glibc internals) in several places, notably:
    `_int_malloc` when servicing a **large-bin-sized** request; `_int_malloc`
    when no bin satisfies a request and the **top chunk is too small**;
    `_int_free` when the freed chunk's size is `>= FASTBIN_CONSOLIDATION_THRESHOLD`
    (`0x10000` / 65536); and unconditionally in `malloc_trim()` and `mallopt()`.
    An attacker who controls allocation sizes can therefore *summon* consolidation
    on demand — most simply with a single large `malloc` — and weaponize the
    state transition it causes.

Two payoffs dominate. First, **bypassing the fastbin double-free check**: a chunk
freed into a fastbin still carries its in-use bit; consolidation clears it and
moves it to the unsorted bin, so freeing the *same pointer* again no longer trips
the "double free or corruption (fasttop)" guard — yielding a duplicated chunk.
Second, **a libc leak / write target**: fastbin chunks only ever store a forward
heap pointer, but once consolidated into the doubly-linked unsorted bin a chunk's
`fd`/`bk` point at the `main_arena` (libc), so a read-after-free now leaks a libc
address instead of just a heap address.

## Walkthrough

shellphish's how2heap `fastbin_dup_consolidate.c` turns consolidation into a
double-free. On modern glibc (tcache present) it first fills the tcache so the
target free reaches the fastbin:

```c
/* fill the 0x40 tcache bin so the next free goes to the fastbin */
for (int i = 0; i < 7; i++) tcache[i] = malloc(0x40);
for (int i = 0; i < 7; i++) free(tcache[i]);

void *p1 = malloc(0x40);
free(p1);                 /* tcache full -> p1 lands in the 0x40 fastbin   */

void *p2 = malloc(0x400); /* LARGE request -> triggers malloc_consolidate  */
                          /* p1's fastbin chunk consolidates into top;     */
                          /* p2 is carved from top and p1 == p2 (alias!)   */

free(p1);                 /* p1 is no longer "in a fastbin" -> no fasttop
                             double-free abort; it re-enters a bin         */

void *p3 = malloc(0x400); /* hands back the same chunk again: p2 == p3     */
```

The `malloc(0x400)` is the lever: it forces `malloc_consolidate`, which clears
`p1`'s fastbin membership so the subsequent `free(p1)` is *not* detected as a
double free. The result is two live pointers (`p2`, `p3`) to one chunk.

??? example "Expected result of fastbin_dup_consolidate.c"
    ```text
    Allocated two fastbins: p1=0x...  p2=0x...
    Now free p1!
    Allocated large chunk p3=0x...   <- the malloc that triggers consolidate
    Trigger the double free vulnerability!  free(p1) again
    Now p1, p3 and p4 are pointing to the same chunk:
      p1 = 0x55...010
      p3 = 0x55...010
      p4 = 0x55...010
    ```
    Two (or three) independent allocations resolve to the *same* address — a
    duplicated chunk obtained without ever tripping the fastbin double-free guard.

!!! warning
    Sizes are version-sensitive. The "large" request must be big enough to take
    the large-bin/consolidation path (≈`0x400`+), and on glibc ≥ 2.26 you must
    account for the tcache (fill it, or use sizes outside the tcache range) or the
    free never reaches the fastbin at all. The `FASTBIN_CONSOLIDATION_THRESHOLD`
    (`0x10000`) path is a *different* trigger (consolidation during a large free),
    not the one this PoC uses.

## Detection

After consolidation a stale pointer that the program still treats as live is a
use-after-free / double-free; ASan and glibc's own `malloc(): ...` /
`free(): double free or corruption` messages fire when the duplicated chunk is
mishandled. Heap trackers that diff bin state across a large allocation can spot
fastbins draining into the unsorted bin unexpectedly.

## Mitigation

The abuse rides on top of a [double-free](double-free.md) or
[use-after-free](use-after-free.md); eliminating the dangling/duplicate pointer
removes it. tcache double-free keys, fastbin `fasttop` checks, and unsorted-bin
consistency checks catch many follow-on corruptions. Hardened allocators that
coalesce eagerly (no deferred fastbins) remove the time-of-consolidation gap
entirely.

## References

- [shellphish/how2heap — glibc_2.35/fastbin_dup_consolidate.c](https://github.com/shellphish/how2heap/blob/master/glibc_2.35/fastbin_dup_consolidate.c)
- [ir0nstone — malloc_consolidate()](https://ir0nstone.gitbook.io/notes/binexp/heap/malloc_consolidate)
