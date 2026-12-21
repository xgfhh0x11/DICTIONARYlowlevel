# tcmalloc Insert to Lookaside

> The classic Windows-XP lookaside-list overflow primitive — overwriting the FLink of a freed chunk in a singly-linked, lightly-checked per-thread cache so a later allocation returns an attacker-chosen address — and the conceptual ancestor of tcmalloc's FreeList[X] insertion.

## Mechanism

!!! note
    A **lookaside list** (LAL) is a fast front-end cache of free chunks for small size
    classes, **singly linked through a single forward pointer (FLink)** stored inside
    each free chunk. Its defining property — and its weakness — is speed over safety:
    unlike the back-end FreeList, the LAL performs **far fewer sanity checks** when a
    chunk is unlinked. Allocation simply reads the head, follows `head->FLink`, and
    returns the chunk.

    The invariant violated is identical in spirit to a glibc fastbin or a tcmalloc
    size-class FreeList: the FLink is assumed to be allocator-written and to point at
    another genuine free chunk. An overflow from an adjacent allocated chunk into a
    freed LAL chunk overwrites that FLink. When the corrupted chunk is later handed out,
    the *following* allocation of the same size follows the forged FLink and returns a
    destination of the attacker's choosing — "an existing allocated chunk can write
    arbitrary data on a contiguous free LookAside chunk … and when later allocated, its
    FLINK will be pointing to a destination of the attacker's choosing."

    This is the technique tcmalloc's
    [../primitive/tcmalloc-insert-to-freelist-x.md](tcmalloc-insert-to-freelist-x.md)
    explicitly revives: Sean Heelan described the tcmalloc primitive as giving "the same
    effect as the *Insert to Lookaside* technique that was popular on Windows XP but has
    since been killed on Windows Vista and 7." The two are the same class of
    singly-linked-cache FLink/`next` poisoning, separated by allocator and era.

## Walkthrough

High-level, conceptual (Windows XP/2003 LAL, per the public BlackHat/CanSecWest material):

1. **Groom the lookaside.** Allocate and free same-size chunks so a victim freed chunk
   sits in the size-class lookaside list, adjacent to an overflow source.

2. **Overflow the FLink.** A heap overflow from the source writes past its bounds into
   the freed neighbour's first word, replacing the FLink with `target`.

```text
LAL[size]:  head -> [victim].FLink  ->  next-free ...
overflow:   [victim].FLink := target          (few/no checks on unlink)

alloc(size) -> returns victim
alloc(size) -> follows target -> returns attacker-chosen address
```

3. **Receive the forged chunk.** The second allocation returns `target`; the
   application's subsequent write into that "allocation" becomes a write at the
   attacker's address — historically used to overwrite a function pointer or lock
   routine.

??? example "Why the lookaside, not the freelist"
    The LAL was the favoured target precisely because the back-end FreeList added
    safe-unlink-style checks earlier. The lookaside traded those checks for speed, so
    FLink poisoning stayed trivially reliable on XP/2003 — the same trade-off Heelan
    later observed in tcmalloc's unchecked `SLL_Pop`.

!!! warning
    On Windows this primitive was **retired with Vista/7**, which replaced lookaside
    lists with the Low Fragmentation Heap and added encoded/validated metadata. Its
    relevance today is (a) legacy XP/2003-era targets and (b) as the named template for
    modern revivals in allocators that still omit such checks, like tcmalloc.

## Detection

- **Heap-validation / GFlags.** Page-heap and heap-validation tooling on Windows
  detects the overflow into freed lookaside metadata at corruption time.
- **Wild allocations.** An allocation returning a non-heap or unaligned pointer is a
  direct symptom of a forged FLink/`next`.
- **Allocator integrity asserts.** Encoded-metadata heaps (LFH, modern allocators)
  fault when a decoded link is implausible.
- **Grooming churn.** Repeated same-size alloc/free storms to place a victim in the
  cache are visible to allocation profilers and ETW heap tracing.

## Mitigation

- **Use a hardened heap front-end.** Windows' LFH (Vista+) with encoded metadata and
  validation eliminates the classic lookaside FLink overwrite; analogous tcmalloc
  hardening (span-membership validation, sanitizing builds) closes the equivalent gap.
- **Guard pages / redzones** between size-class chunks catch the small overflow into a
  neighbour's link.
- **Fix the feeding overflow:**
  [../primitive/heap-buffer-overflow.md](heap-buffer-overflow.md) into an
  adjacent freed chunk is the prerequisite — remove it and the primitive has nothing to
  corrupt.

## References

- [Practical Windows XP/2003 Heap Exploitation — McDonald & Valasek (BlackHat USA 2009)](https://blackhat.com/presentations/bh-usa-09/MCDONALD/BHUSA09-McDonald-WindowsHeap-PAPER.pdf)
- [Exploit Necromancy in TCMalloc — Insert to FreeList[X] (explicit "Insert to Lookaside" analogy) — Sean Heelan (2011)](https://sean.heelan.io/2011/04/14/exploit-necromancy-in-tcmalloc-reviving-the-4-to-n-byte-overflow-primitive-with-insert-to-freelistx/)
- [Preventing the exploitation of user mode heap corruption vulnerabilities — Microsoft MSRC](https://msrc-blog.microsoft.com/2009/08/04/preventing-the-exploitation-of-user-mode-heap-corruption-vulnerabilities/)
