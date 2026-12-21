# tcmalloc Insert to FreeList[X]

> Reviving the classic "4-to-N byte overflow" primitive in tcmalloc: a tiny overflow into a freed object's first word redirects a size-class free list head, so the next allocation of that class returns an attacker-influenced region — a controlled N-byte write where only ~4 bytes of corruption were available.

## Mechanism

!!! note
    tcmalloc keeps a per-thread (or per-CPU) **FreeList for each size class**. Free
    objects are singly linked through the **first word of the freed region**, and the
    list head lives in the cache structure. The pop path (`SLL_Pop`) is deliberately
    minimal: Sean Heelan's original Infiltrate-2011 analysis stresses there "are no
    checks of any kind on the value of the `*list` pointer" — no span-membership test,
    no alignment, no freed-state cookie.

    The boundary crossed here is the same trust as
    [../primitive/tcmalloc-arbitrary-address-return.md](tcmalloc-arbitrary-address-return.md)
    — the `next` word is assumed allocator-written — but the *leverage* is different and
    is what makes this primitive notable. A vulnerability that only allows a **small**
    overflow (the canonical "4-byte" overwrite of an adjacent freed chunk's forward
    pointer) is converted into an **N-byte** overflow: by inserting a forged node so the
    list head points to an attacker-chosen address, the *next allocation of size class
    X* returns that region, and the application's own write into the freshly "allocated"
    object becomes a write of arbitrary length at the attacker's target. Heelan framed
    it as bringing back the Windows-XP-era "Insert to Lookaside" effect that hardening
    killed elsewhere but that survives in tcmalloc because of its missing integrity
    checks.

## Walkthrough

High-level, from Heelan (2011) and the Jardin (2025) revival — conceptual only:

1. **Find a small overflow.** A bug allows overwriting a few bytes past an allocation
   into an *adjacent freed object* of the same size class — enough to clobber that
   object's first word (its `next`/forward pointer).

2. **Redirect the list head.** Overwriting the forward pointer "redirects the list head
   to an address they control," i.e. injects a forged node into `FreeList[X]`. No
   validation rejects the out-of-heap pointer on pop.

```c
/* victim B is freed and sits in FreeList[X]; A is the overflow source */
free(B);                         /* FreeList[X] head -> B -> ...        */
/* small (~ptr-width) overflow from A clobbers B.next */
*(void **)B = (void *)target;    /* B.next = chosen address             */

malloc(X);                       /* pops B                              */
void *p = malloc(X);             /* pops 'target' -> attacker region    */
/* the program's normal write into p is now an N-byte write at target  */
```

3. **Let the app do the N-byte write.** Because the returned object is treated as a
   normal allocation, whatever the application writes into it (which may be much larger
   than the original 4-byte overflow) lands at `target`.

??? example "4-to-N amplification"
    The defining property: corruption *capacity* and write *capacity* are decoupled. A
    single-pointer overwrite of list metadata yields a full-size attacker-controlled
    allocation, so the effective write width is bounded by the size class, not by the
    original bug — exactly the amplification the Phrack-era lookaside overflows gave on
    Windows XP.

!!! warning
    Practical constraints from the public writeups: the forged region usually must
    **never reach `free()`** (freeing a non-heap pointer crashes), and a **memory leak**
    is typically needed to choose a useful, reliably-located `target`. Per-CPU tcmalloc
    requires CPU pinning so the poisoned list and the follow-up allocations share a
    cache.

## Detection

- **ASan / debug allocator.** Catches the adjacent-object overflow at the corruption
  site before the forged head is ever popped.
- **Wild-pointer allocations.** A `malloc` of class X returning an unaligned address or
  one outside any owned span indicates an injected FreeList node.
- **Grooming signatures.** Heavy same-size-class alloc/free churn to position a freed
  victim at the list head is visible in allocation profilers.
- **Heap canaries / redzones.** Inter-object redzones (where supported) flag the small
  overflow into the neighbour's metadata.

## Mitigation

- **Upgrade tcmalloc / enable integrity checks.** Modern releases validate that popped
  objects belong to the owning span and offer sanitizing builds that abort on a forged
  `next` — directly closing the "no checks on `*list`" gap Heelan exploited.
- **Prefer the per-CPU front-end**, which complicates cross-span forged pointers.
- **Add inter-allocation redzones / guard pages** for size classes carrying
  attacker-reachable buffers so the small overflow is caught.
- **Fix the root overflow:**
  [../primitive/heap-buffer-overflow.md](heap-buffer-overflow.md) /
  [../primitive/controlled-size-allocation.md](controlled-size-allocation.md)
  grooming that enables precise adjacency.

## References

- [Exploit Necromancy in TCMalloc — Reviving the 4-to-N Byte Overflow Primitive with Insert to FreeList[X] — Sean Heelan (2011)](https://sean.heelan.io/2011/04/14/exploit-necromancy-in-tcmalloc-reviving-the-4-to-n-byte-overflow-primitive-with-insert-to-freelistx/)
- [Utilize TCMalloc's Necromancy to Bring Back the 4-to-N Byte Overflow Primitive with Insert to FreeList — Jose Jardin (2025)](https://josejardin.medium.com/utilize-tcmallocs-necromancy-to-bring-back-the-4-to-n-byte-overflow-primitive-with-insert-to-9c1a1527c138)
- [TCMalloc design overview — google/tcmalloc](https://github.com/google/tcmalloc/blob/master/docs/design.md)
