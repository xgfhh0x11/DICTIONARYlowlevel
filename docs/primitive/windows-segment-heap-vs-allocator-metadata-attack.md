# Windows Segment Heap VS Allocator metadata attack

> Corrupting the encoded size field of a Segment Heap Variable-Size (VS) chunk header so the probabilistic field-encoding check is bypassed and the allocator hands back a chunk overlapping its live neighbour.

## Mechanism

!!! note "The broken invariant"
    The Segment Heap (Windows 10+, default-on for Windows-app/AppContainer and many
    system/protected processes) routes allocations through LFH / **VS (Variable
    Size)** / Backend / Large paths. Used VS chunks are prefixed with a
    `_HEAP_VS_CHUNK_HEADER` whose `Sizes` word encodes `MemoryCost`, `UnsafeSize`
    (chunk size in 0x10-byte units), `UnsafePrevSize`, and `Allocated`. The
    allocator trusts these to find adjacent chunks and to coalesce; the invariant
    is that the encoded sizes faithfully describe geometry.

The fields are XOR-**encoded with two secrets**: the per-heap `RtlpHpHeapGlobals`
and the chunk's own address. A blind overwrite therefore decodes to a
*pseudo-random* size and normally fails the consistency check (`__fastfail`).

!!! warning "Probabilistic bypass"
    The published bypass is **probabilistic**: pick the *smallest* VS chunk class
    (~0x4010) and clobber the encoded `UnsafeSize`. Because the real size is near
    the minimum, the decoded random value is very likely *larger*, still passes
    the check, and yields a chunk whose boundary now **overlaps** the neighbour.
    Free VS chunks carry an `_RTL_RB_TREE` node header whose operations are
    integrity-checked, so the attack centres on **used-chunk size fields**, not
    forging RB-tree links.

## Walkthrough

Conceptual reproduction (see Yason and the Blue Frost VS-allocator research):

1. Shape the free-tree so a controllable chunk is physically adjacent to the target
   (see [Segment Heap VS subsegment grooming](segment-heap-vs-subsegment-grooming.md)).
2. Overflow into the adjacent header's encoded `UnsafeSize`.
3. Use the smallest chunk class so the decode likely yields a *larger* size:

    ??? example "Representative logic (not a working exploit)"
        ```c
        // decode(clobbered, RtlpHpHeapGlobals, chunk_addr) probably > real size
        overflow_into(&vs_header.Sizes /*UnsafeSize*/, clobbered);
        ```

4. Free + realloc so the allocator adopts the inflated boundary, returning a chunk
   that overlaps the live neighbour (see [overlapping chunks](overlapping-chunks.md)).
5. Use the overlap as a relative write / type confusion. Expect low per-attempt
   reliability; failures manifest as crashes/bugchecks.

## Detection

- Full PageHeap + Application Verifier — VS overflows fault at the write.
- `STATUS_HEAP_CORRUPTION` / `FAST_FAIL_HEAP_METADATA_CORRUPTION` clusters: the
  probabilistic technique fails often before it succeeds.
- WER/EDR crash bursts correlated with alloc → free → realloc churn / spray patterns.
- ASAN/HWASAN in test builds.

## Mitigation

- **VS header field encoding** with a per-heap random key (`RtlpHpHeapGlobals` +
  chunk address) — the root mitigation that forces probabilistic-only attacks.
- Decoded-size + RB-tree/linked-list integrity checks with `__fastfail`
  (see [validate heap integrity](../mitigation/validate-heap-integrity.md)).
- Guard pages on subsegments ≥ 64 KB (note: backend blocks are not guard-paged);
  heap base-address randomization frustrating grooming.
- Segment Heap default-on broadens coverage; 19H1 extended segment-heap-style
  metadata protection into the kernel pool
  (see [Windows 10 19H1 pool overflow exploitation](../kernel/windows-10-19h1-pool-overflow-exploitation.md)).

## References

- [Windows 10 Segment Heap Internals — Mark Vincent Yason (Black Hat USA 2016, mirror)](https://github.com/datntsec/WINDOWS-10-SEGMENT-HEAP-INTERNALS/blob/master/README.md)
- [Windows Segment Heap: Attacking the VS Allocator — Blue Frost Security Labs (2022)](https://labs.bluefrostsecurity.de/blog.html/2022/08/16/windows-segment-heap-attacking-the-vs-allocator/)
- [Scoop the Windows 10 pool! — Bayet & Fariello (SSTIC 2020)](https://www.sstic.org/media/SSTIC2020/SSTIC-actes/pool_overflow_exploitation_since_windows_10_19h1/SSTIC2020-Article-pool_overflow_exploitation_since_windows_10_19h1-bayet_fariello.pdf)
