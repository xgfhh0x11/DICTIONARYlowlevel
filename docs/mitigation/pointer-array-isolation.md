# Pointer-array isolation (OOL ports kheap)

> XNU segregates arrays of pointers — most notably out-of-line (OOL) Mach port arrays — into their own dedicated kernel heap (kheap / pointer zones), so this historically universal use-after-free reallocation primitive can no longer be confused with arbitrary data objects.

## Mechanism

!!! note "Why the boundary holds"
    Many XNU exploits follow the same recipe: free a victim object, then reallocate the
    same memory with attacker-controlled bytes to forge a fake object (a classic
    use-after-free reclaim). **Arrays of pointers**,
    especially **out-of-line Mach port descriptors** (`ipc_kmsg` OOL ports), made an
    ideal generic reclaim object: an attacker controls a large, size-flexible array of
    8-byte slots that the kernel later dereferences as pointers — a near-universal way
    to land controlled pointer values into a freed slot.

    **Pointer-array isolation** moves these allocations into their **own kheap / set of
    pointer zones**, kept separate from ordinary data buffers. Because zone-based
    sequestering only allows memory to be reused by allocations from the *same* zone, a
    freed object in a data zone can no longer be reclaimed by an OOL-ports spray, and
    vice-versa. The security boundary is **spatial type separation**: the set of objects
    that can possibly alias a given freed allocation shrinks dramatically, removing the
    "one spray fits all" primitive. This complements
    [kalloc_type](kalloc-type.md) type-based segregation and
    [kheap segregation](kheap-segregation.md); pointer arrays get special handling
    because they all share the same type *signature* and so cannot be diversified by
    signature alone — they are separated by dedicating a kheap to them.

## Walkthrough

High-level, conceptual (from Apple's XNU memory-safety writeup):

1. **Classify allocations.** The allocator distinguishes pointer-array allocations
   (e.g. OOL port arrays) from general data, routing them to dedicated pointer zones /
   a pointer kheap rather than the shared data kheap.
2. **Cache the zone.** Variable-sized pointer-array allocations don't map to a single
   fixed zone, so the `ZONE_ID_*` / zone id of the chosen kheap's start is cached for
   fast runtime routing.
3. **Constrain reuse.** Freed slots in a data zone are only ever handed back to data
   allocations; an attacker spraying OOL ports lands in the pointer kheap, not on the
   victim data object.
4. **Force vuln-specific work.** With the generic spray gone, an attacker must find a
   reclaim object in the *same* zone as the victim — far fewer candidates, often none.

??? example "Conceptual routing only"
    ```
    /* general data  -> data kheap / kalloc.type.* zone   */
    /* OOL port array -> dedicated pointer kheap (ZONE_ID_*) */
    ```
    Illustrative shape only — no struct layouts, zone constants, or grooming recipes.

!!! warning
    Isolation shrinks but does not eliminate reuse: an attacker can still try to reclaim
    a freed pointer-array with *another* pointer-array, or pivot to in-zone candidates.
    Effectiveness depends on correct allocator adoption and on attackers lacking a same-zone
    confusion target — see kalloc zone grooming.

## Detection

- On managed Apple platforms this is largely a **preventive** allocator property; runtime
  **strict-free** / zone-mismatch checks panic when an object is freed to the wrong zone,
  which can indicate corruption or exploitation attempts.
- Unexpected zone-related kernel panics, or heavy OOL-port / Mach-message spray patterns,
  are anomalies worth correlating.

## Mitigation

- **Deploy / keep current** the XNU allocator features: pointer-array isolation,
  [kalloc_type](kalloc-type.md), and [kheap segregation](kheap-segregation.md) ship with
  modern iOS/macOS — stay on supported versions.
- For kernel developers: route pointer arrays through the typed/pointer allocation APIs and
  heed `-Wxnu-typed-allocators` so new code inherits the isolation rather than falling back
  to a generic data zone.
- Combine with [zone-require](zone-require.md) to validate that objects live in their
  expected zone before trust-sensitive use.
- **Known-bypass caveat:** segregation raises cost but a same-zone reclaim target or an
  un-isolated allocation site can still enable UAF exploitation.

## References

- [Apple Security — Towards the next generation of XNU memory safety: kalloc_type](https://security.apple.com/blog/towards-the-next-generation-of-xnu-memory-safety/)
- [Project Zero — A survey of recent iOS kernel exploits](https://projectzero.google/2020/06/a-survey-of-recent-ios-kernel-exploits.html)
