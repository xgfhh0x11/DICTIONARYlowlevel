# House of Fun

> Large-bin "front link" attack: abusing the size-sorted `fd_nextsize`/`bk_nextsize` insertion code so that linking a freed chunk into a large bin writes a controlled heap pointer to an arbitrary address.

## Mechanism

!!! note "Invariant being abused"
    Large bins are **doubly, size-sorted** lists. Beyond the ordinary `fd`/`bk`
    list pointers, each *head-of-size* chunk also carries `fd_nextsize` and
    `bk_nextsize`, a second list that links the distinct sizes together. When
    `_int_malloc` moves a chunk from the unsorted bin into a large bin, it has to
    splice the chunk into **both** lists. The "front link" path runs when the
    inserted `victim` is *smaller* than the smallest chunk currently in the bin:

    ```c
    victim->fd_nextsize = fwd;
    victim->bk_nextsize = fwd->bk_nextsize;
    fwd->bk_nextsize = victim;
    victim->bk_nextsize->fd_nextsize = victim;   /* <-- write primitive */
    ```

    The last line is an unchecked **back-write**: it stores `victim`'s address
    into `victim->bk_nextsize->fd_nextsize`, i.e. into `bk_nextsize + 0x20`
    (the `fd_nextsize` offset). If an attacker has corrupted the existing
    head chunk's `bk_nextsize` to `target - 0x20`, the allocator writes a heap
    address straight into `target`. The check that *would* stop this
    (`fwd->bk_nextsize->fd_nextsize == fwd`) only guards the *larger-than* branch
    of the same `if`, so the smaller-insert "front" path slips past it on
    glibc ≥ 2.30. This is the same primitive commonly called the **large bin
    attack**; "House of Fun" is the framing that chains it as a self-contained
    arbitrary-write primitive.

## Walkthrough

Applies to glibc 2.23 – 2.35 (the smaller-insert path survives the 2.30
hardening). Requires the ability to write into a freed large-bin chunk's
metadata (UAF or overlap) plus an address leak.

1. **Groom two large chunks of different sizes.** Allocate `p1` (larger) and
   `p2` (smaller), both in the same large-bin index but with *distinct* sizes so
   they occupy separate nodes of the `*_nextsize` list. Allocate guard chunks
   between them so neither coalesces with the top chunk.

2. **Stage `p1` in the large bin.** Free `p1` into the unsorted bin, then trigger
   a request that forces the allocator to sort the unsorted bin. `p1` is now the
   head-of-size node in the large bin and holds valid `fd_nextsize`/`bk_nextsize`
   (pointing at itself, since it is alone).

3. **Corrupt `p1->bk_nextsize`.** Using the UAF/overflow, overwrite the freed
   `p1`'s `bk_nextsize` field with `target - 0x20`. `target` is the address you
   want a heap pointer written to (a libc global, a function-table base, a saved
   pointer, etc.).

4. **Free `p2` and re-sort.** Free the *smaller* `p2` into the unsorted bin, then
   make another allocation that drives the sorter. Because `size(p2) < size(p1)`,
   the allocator takes the front-link branch and runs
   `victim->bk_nextsize->fd_nextsize = victim`, writing `&p2`'s chunk address
   into `target`.

5. **Result.** `*target` now holds a heap address you control the contents of.
   Point `target` at, e.g., a printf dispatch-table pointer
   (see [house-of-husk](house-of-husk.md)) or a saved object pointer to escalate
   to control flow.

!!! warning "Footguns"
    - The write value is a **heap address you do not choose directly** — you only
      choose *where* it lands. You must already be able to control the *contents*
      at that heap address (it is `&p2`'s chunk), so plan the fake structure there
      in advance.
    - `size(p2)` must be strictly less than `size(p1)` *and* both must land in the
      same large-bin index, or the insertion takes the wrong branch.
    - On glibc ≥ 2.30 the *larger-insert* variant is dead; only the smaller-insert
      front path remains usable.

## Detection

- Sorting-time assertion failures or `malloc(): corrupted ... link` aborts when
  the forged `bk_nextsize` does not satisfy partial sanity checks.
- A large-bin node whose `bk_nextsize` points outside the heap into a libc
  global is a strong heap-integrity-checker signal.

## Mitigation

- glibc 2.30 added `fwd->bk_nextsize->fd_nextsize == fwd` and `bck->fd == fwd`
  consistency checks; these kill the *larger-insert* large-bin attack but not the
  smaller-insert front path used here.
- Hardened allocators that validate the full `*_nextsize` ring on insertion, or
  that randomize/guard freelist metadata, defeat the technique.
- Eliminating the underlying UAF/overflow on freed large chunks removes the
  prerequisite entirely.

## References

- [Large Bin Attack — Axura](https://4xura.com/binex/heap/large-bin-attack/)
- [shellphish/how2heap — large_bin_attack.c](https://github.com/shellphish/how2heap/blob/master/glibc_2.35/large_bin_attack.c)
- [Overview of GLIBC heap exploitation techniques — 0x434b](https://0x434b.dev/overview-of-glibc-heap-exploitation-techniques/)
