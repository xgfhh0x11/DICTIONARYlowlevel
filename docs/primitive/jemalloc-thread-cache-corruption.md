# jemalloc Thread cache (magazine) corruption

> Corrupt a per-thread cached free-region pointer so the next same-size `malloc()` returns an attacker-chosen address.

## Mechanism

!!! note "The invariant being broken"
    To avoid arena-lock contention, jemalloc keeps a **per-thread cache** of recently
    freed regions grouped by size class. In the classic *magazine* variant the
    per-thread structure is a magazine rack (`mag_rack_t`) of per-bin magazines
    (`mag_t`); a magazine is essentially an **array of pointers (`rounds[]`) to free
    regions** plus a count. In modern jemalloc the equivalent is `tcache_t` with
    per-bin pointer stacks. The cache is a LIFO of raw pointers the allocator returns
    on the fast path **without re-validating them** — and (per the public write-ups)
    this metadata is itself allocated via ordinary `malloc()`, so it lives among
    normal regions and is reachable by the same overflow/UAF primitives.

Corrupt a cached pointer (or the `rounds[]` array / count) and the next same-size
`malloc()` on that thread returns an attacker-chosen address — an
**arbitrary-allocation ("malloc-anywhere") primitive**.

## Walkthrough

High-level, drawn from Phrack #68 (which is the deepest public treatment, since
Firefox's jemalloc did not use magazines) and the Project Zero MMS write-up:

1. Groom so the magazine rack / magazine (or a `tcache` bin's pointer stack) is
   allocated adjacent to a region you can overflow, or is reachable via a UAF.
2. Overwrite a cached free-region pointer with the address of a target — e.g. where a
   function pointer, vtable pointer, or saved size lives.
3. Trigger an allocation of the matching size class on that thread; the fast path pops
   the poisoned pointer and returns attacker-controlled memory.
4. The program then writes caller-controlled data through that "fresh" allocation,
   converting cache corruption into a controlled write at the chosen address.

??? example "Why determinism helps"
    The Project Zero MMS write-up notes that `malloc → free → malloc` of the same size
    returns the same address — exactly what makes cache-state attacks and UAF
    reclamation reliable in practice.

## Detection

- Validate cached pointers on pop: alignment, that the address lies within a region of
  the right size class/arena, and that it falls inside a managed chunk.
- Canary/red-zone the tcache/magazine structures; junk-fill cached regions so a
  hijacked pointer's contents look wrong.
- Anomaly detection on returned-pointer locality — a tcache returning an address
  outside known chunks is a strong corruption signal.

## Mitigation

- **Pointer obfuscation / safe-linking-style XOR-masking** of cached free pointers, so
  forging a usable pointer also requires a per-thread/per-run secret.
- Store cache control structures away from attacker-reachable data, in guarded or
  randomised locations; segregate metadata from user regions.
- Bounds- and ownership-validate every fast-path pointer in hardened builds; cap/poison
  magazine counts so a corrupted count cannot drive out-of-range reads.

## References

- [Phrack #68:0x0a — Pseudomonarchia jemallocum (argp & huku)](https://phrack.org/issues/68/10)
- [Exploiting the jemalloc Memory Allocator: Owning Firefox's Heap (Black Hat USA 2012)](https://media.blackhat.com/bh-us-12/Briefings/Argyoudis/BH_US_12_Argyroudis_Exploiting_the_%20jemalloc_Memory_%20Allocator_WP.pdf)
- [MMS Exploit Part 3: Constructing the Memory Corruption Primitives — Project Zero](https://projectzero.google/2020/07/mms-exploit-part-3-constructing-primitives.html)
