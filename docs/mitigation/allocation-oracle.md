# Allocation Oracle (ASLR entropy reduction)

> Defeat information-hiding/ASLR without reading memory: probe the address space with allocation requests and use success/failure as an oracle for where the hidden region sits.

## Mechanism

!!! note "Why it works"
    Information-hiding (IH) defenses — CPI's safe region, JIT/CFI metadata,
    isolated stacks — place a sensitive area at a *random hidden address* inside
    the enormous, sparse 64-bit virtual address space, betting the attacker can't
    find it. The classic way to find it is to **read** memory and look for a
    pointer, but probing by read/write crashes the process the moment you touch an
    unmapped hole.

    The allocation oracle removes the crash. Instead of dereferencing addresses,
    the attacker asks the allocator to **map** memory of a chosen size. The
    allocator places a contiguous mapping only if a free *hole* of at least that
    size exists; **success vs. failure of the allocation therefore reveals the
    size of the gaps** in the address space — with no read, no write, no crash.

    By binary-searching over the requested size, the attacker measures the holes
    surrounding the hidden region and infers its location, collapsing the
    entropy that IH relies on. The invariant IH assumed — *the layout of the
    address space is itself a secret* — is false, because the allocator leaks it
    structurally. Oikonomopoulos et al. demonstrated this against real servers
    (nginx, lighttpd).

## Walkthrough

The oracle is a primitive, not a command line; conceptually:

```c
// Attacker controls an allocation primitive reachable in the victim
// (e.g. a request that triggers mmap of an attacker-influenced size).

size_t probe(size_t sz) {
    void *p = victim_alloc(sz);     // does the victim place a mapping of sz bytes?
    int ok = (p != NULL);           // success => a hole >= sz exists nearby
    victim_free(p);
    return ok;                      // 1 bit of layout information, no memory read
}

// Binary-search the largest allocatable size to size the gap, then
// repeat at chosen base hints to localize the hidden region. As the
// measured holes shrink, the candidate range for the hidden area
// narrows -> IH entropy is reduced to brute-forceable.
```

Expected behaviour: as the search proceeds, allocatable size tracks the free gap
between mapped regions; the boundary where allocations start failing marks the
edge of a mapped object, letting the attacker triangulate the hidden region's
position over many probes — all without a single faulting access.

!!! warning "This targets information hiding, not ASLR entropy per se"
    The oracle works precisely because IH defenses assume an *un-probeable*
    address space. It pairs naturally with a write/control primitive: once the
    hidden region is located, the secret metadata (e.g. CPI's safe region) is
    reachable.

## Mitigation

What stops it: making allocation behaviour independent of layout (randomizing
placement, refusing oracle-style size probing), strong sandboxing of the
allocation primitive, or not relying on information hiding for security at all —
the paper's thesis is that IH is fundamentally weak against such structural
oracles.

## References

- Oikonomopoulos, Athanasopoulos, Bos, Giuffrida. *Poking Holes in Information
  Hiding.* USENIX Security 2016. —
  <https://www.usenix.org/system/files/conference/usenixsecurity16/sec16_paper_oikonomopoulos.pdf>
