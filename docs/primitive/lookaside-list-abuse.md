# LookAside List (LAL) abuse

> Poison the unvalidated singly-linked Flink of a free pre-Vista lookaside chunk so the next allocation returns an attacker-chosen address.

## Mechanism

!!! note "The invariant being broken"
    On pre-Vista Windows (NT 4 – XP SP3 / Server 2003), the user-mode heap had a
    *front-end* allocator: the **lookaside list** (`_HEAP_LOOKASIDE`) — an array of
    per-size **singly-linked free lists** of recently-freed chunks, conceptually the
    Windows analogue of a glibc **fastbin**. A freed lookaside chunk stores a single
    forward pointer — the **Flink** — in its *user-data* area. On allocation the heap
    manager checks the lookaside list first, pops the head, and sets the head to that
    chunk's stored Flink, **with no validation**. Unlike the back-end FreeLists, the
    lookaside path performs **no safe-unlinking and no header-cookie check** — so an
    overwritten Flink is a write-what-where / arbitrary-allocation primitive, exactly
    like fastbin / tcache poisoning.

## Walkthrough

High-level, from the FuzzySecurity "Heap Overflows For Humans" tutorials:

1. **Groom** so the target size's lookaside list holds attacker-influenced free chunks
   in a predictable layout.
2. **Corrupt the Flink** of a free lookaside chunk via an adjacent overflow, replacing
   it with a chosen target address.
3. **Drain the list:** one allocation pops the legitimate head, advancing the list head
   to the poisoned Flink.
4. **Second allocation returns the target address** as if fresh heap memory.
5. **Convert to control flow** by writing a sensitive pointer there. Classic pre-Vista
   targets were process-wide function pointers reached during normal execution — e.g.
   the PEB lock routine (`FastPEBLockRoutine`, via `RtlAcquirePebLock`).

!!! warning "Disambiguation"
    This entry is the **user-mode** lookaside list. The Windows **kernel** pool also has
    a separate lookaside concept (`_GENERAL_LOOKASIDE`) — do not conflate them.

## Detection

- Application Verifier / PageHeap + "terminate-on-heap-corruption" catch the
  inconsistent metadata a poisoned free list produces.
- A Flink/lookaside pointer pointing outside the owning heap's regions, or into
  image/stack/PEB ranges, is a strong corruption signal.
- A write to a known sensitive pointer immediately following allocation churn is
  anomalous.

## Mitigation

- **Structural removal (the key one):** per MSRC, lookaside lists "have been removed …
  replaced by the Low Fragmentation Heap (LFH)" — the LFH front-end does not expose the
  unvalidated singly-linked Flink.
- Heap header cookies, safe unlinking, heap-metadata XOR randomization, and
  termination-on-corruption for the broader heap.
- Inventory/audit any remaining XP/2003-era systems still running this allocator.

## References

- [Microsoft MSRC — Preventing the exploitation of user mode heap corruption vulnerabilities (2009)](https://www.microsoft.com/en-us/msrc/blog/2009/08/preventing-the-exploitation-of-user-mode-heap-corruption-vulnerabilities)
- [FuzzySecurity — Heap Overflows For Humans 102 (mr_me)](https://fuzzysecurity.com/tutorials/mr_me/3.html)
- [FuzzySecurity — Heap Overflows For Humans 102.5 (mr_me)](https://fuzzysecurity.com/tutorials/mr_me/4.html)
