# tcmalloc Arbitrary Address Return

> Corrupting the `next` link of a freed object in a tcmalloc size-class free list (via overflow, UAF, or double free) so the allocator hands a later `malloc` an attacker-chosen address — tcmalloc's analogue of fastbin-dup / tcache poisoning.

## Mechanism

!!! note
    tcmalloc serves each small **size class** from a **singly-linked free list** whose
    head lives in a (thread- or CPU-local) cache structure and whose links live
    **inside the freed objects themselves** — the first word of a free region is its
    `next` pointer. The allocator's pop path (`SLL_Pop` and friends) trusts that this
    `next` word is a list link it wrote: it reads the head, sets the head to
    `head->next`, and returns the old head. **There is no validation that `next` points
    into a span the allocator owns, no alignment check, and no freed-state cookie.**

    The invariant being violated is "the `next` word of a free object was written by the
    allocator and only ever points to another free object on the same list." If an
    attacker writes that word — by overflowing into a freed neighbour, dereferencing a
    dangling pointer, or freeing the same object twice — the list is poisoned. As the
    ArcHeap authors put it, corrupting a freed chunk means "allocations will remove a
    chunk from list and set the list head, finally leading to modifying the head. Then,
    the next allocation will return a corrupted memory address, which is controlled by
    attackers." They note this is "analogous to fast-bin-dup in ptmalloc." Because
    tcmalloc omits the freed-chunk security checks ptmalloc later added, even a plain
    double free duplicates allocations directly.

## Walkthrough

High-level, mirroring the ArcHeap PoC (`§A`, "arbitrary address return") — links via the
first word of a free object, exactly like
[../primitive/tcache-poisoning.md](tcache-poisoning.md):

```c
/* all same size class S, served by one singly-linked FreeList */
void *a = malloc(S);
void *b = malloc(S);

free(b);            /* FreeList head -> b -> ...        */
free(a);            /* FreeList head -> a -> b -> ...   */

/* overflow / UAF / double-free lets us rewrite the head object's next word */
*(void **)a = (void *)target;   /* a.next = target (no validation in SLL_Pop) */

malloc(S);          /* pops a                               */
void *x = malloc(S);/* pops 'target' -> attacker-chosen ptr */
/* x now aliases attacker-controlled memory -> arbitrary write */
```

1. Groom the target size class so victim objects sit at the head of its free list.
2. Use the bug (overflow into the freed neighbour / UAF / double free) to overwrite the
   head object's first word with `target`.
3. Allocate to drain past the legitimate head; the following `malloc` returns `target`.
4. Writing through the returned pointer yields an arbitrary write at `target`.

??? example "Why no checks fire"
    Public PoCs highlight that the corrupted pointer survives because the front-end pop
    path performs no span-membership or alignment test. The ArcHeap source comment for
    the technique notes "tcmalloc has a next chunk address at the end of a chunk" and
    relies on that link directly. Keeping the corrupted object inside the thread/CPU
    cache (don't let it flush to the central free list, which tracks object *indices*)
    keeps exploitation reliable.

!!! warning
    Reliability depends on cache locality. In modern **per-CPU** tcmalloc the front-end
    is keyed by the running CPU, so frees and the follow-up allocations must land on the
    same logical CPU — pin the thread (e.g. `sched_setaffinity`). Hardened/sanitized
    builds add freelist integrity checks that abort on a poisoned or double-freed link.

## Detection

- **ASan / allocator debug builds.** Building with AddressSanitizer or tcmalloc's
  debug/sanitizing modes catches the double-free and the out-of-bounds write into the
  freed object at the moment of corruption.
- **Crash forensics.** A `malloc` returning an unaligned pointer, or a pointer outside
  any owned span, is a strong list-poisoning tell; crashes in the front-end pop path
  with a wild head pointer indicate this primitive.
- **Allocation telemetry.** Bursts of same-size-class alloc/free pairs (grooming) and
  repeated frees of the same address are observable in allocation profilers.
- **Guarded reuse.** Freed-memory poison/quarantine fill (where enabled) faults when an
  attacker probes a recycled region.

## Mitigation

- **Use current tcmalloc / per-CPU front-end.** Modern releases validate that a popped
  object belongs to the owning span and prefer the per-CPU cache, breaking naive
  cross-span forged pointers.
- **Enable freelist integrity / sanitizer support** in builds that offer it so a
  corrupted or duplicated `next` aborts instead of being honoured.
- **Eliminate the feeding bug class:**
  [../primitive/double-free.md](double-free.md),
  [../primitive/use-after-free.md](use-after-free.md), and
  [../primitive/heap-buffer-overflow.md](heap-buffer-overflow.md) into
  freed objects.

## References

- [Automatic Techniques to Systematically Discover New Heap Exploitation Primitives — Yun, Kapil, Kim (USENIX Security 2020)](https://www.usenix.org/conference/usenixsecurity20/presentation/yun)
- [ArcHeap paper PDF (arXiv:1903.00503)](https://arxiv.org/pdf/1903.00503)
- [sslab-gatech/ArcHeap (GitHub)](https://github.com/sslab-gatech/ArcHeap)
- [TCMalloc design overview — google/tcmalloc](https://github.com/google/tcmalloc/blob/master/docs/design.md)
