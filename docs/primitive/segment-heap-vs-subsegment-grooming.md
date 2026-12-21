# Segment Heap VS subsegment (VS) grooming

> Shaping the Segment Heap's Variable Size allocator — its `_HEAP_VS_SUBSEGMENT`s and best-fit free tree — so a victim object lands adjacent to attacker-controlled data despite encoded VS chunk headers.

## Mechanism

The Variable Size (VS) allocator services Segment Heap requests of 1 to `0x20000` bytes that are not (yet) handled by an LFH bucket. VS blocks live inside *VS subsegments* — backend blocks whose first page-range descriptor carries the `PAGE_RANGE_FLAGS_VS_SUBSEGMENT` (0x20) flag — and each block begins with a `_HEAP_VS_CHUNK_HEADER`.

!!! note
    The invariant a defender must understand: the VS allocator is **deterministic and best-fit**, and that determinism is exactly what grooming exploits. `RtlpHpVsContextAllocate()` walks the VS free tree (`VsContext.FreeChunkTree`) keyed on the block's `Header.Sizes.KeyULong`, choosing the smallest free block that fits and, on ties, "the most committed free block." Large blocks are split unless the remainder would be `< 0x20` bytes. So an attacker who controls allocation sizes and timing can predict *which* free block a victim allocation will be carved from — and therefore which neighbor sits immediately before/after it. The hardening on top of this is that the `_HEAP_VS_CHUNK_HEADER` size/state fields are **encoded** (XOR-combined with a per-heap key), and free blocks are linked through a red-black tree node rather than classic unlinkable list pointers. This is why VS metadata corruption is not "free": forging a valid header requires knowing the heap key and the exact address being faked, which generally forces a prior information leak.

Because LFH activation pulls a size out of the VS path once its bucket is hot, an attacker can also use the *boundary* between VS and LFH to steer a victim object: keeping a size cold leaves it under VS (predictable best-fit adjacency); driving the bucket active moves it to LFH.

## Walkthrough

High-level, drawn from public Segment Heap VS research (Yason's internals paper and subsequent VS-allocator attack write-ups):

1. **Pick the target size band.** Choose a victim allocation size in the VS range (`<= 0x20000`) whose LFH bucket is not activated, so it is guaranteed to traverse the VS allocator.
2. **Normalize the free tree.** Allocate and free a controlled pattern of VS blocks so the VS free tree contains a free block of exactly the best-fit size for the victim, with predictable committed state ("memory cost").
3. **Create the adjacency.** Carve an attacker-controlled block and the victim from consecutive splits of the same (or neighboring) free region, so the two end up contiguous inside one VS subsegment.

    ```text
    [ attacker VS block ][ victim VS block ]   <-- adjacent inside one _HEAP_VS_SUBSEGMENT
       (overflow source)   (corruption target)
    ```

4. **Trigger the bug.** A linear overflow from the attacker block writes into the victim's `_HEAP_VS_CHUNK_HEADER` or body.

!!! warning
    Because the header is encoded, naive overflow corrupts the encoded size and is caught at the next allocate/free coalescing check (the coalescing path validates `_HEAP_VS_CHUNK_HEADER` size/allocated fields). Public research notes that turning this into a controlled primitive "requires some degree of information leakage" — leaking the heap key and the exact header address — which is the practical bar an exploit must clear and a useful detection chokepoint.

## Detection

- Run the target under **PageHeap/Application Verifier**; VS overflows into an adjacent chunk surface as immediate access violations rather than silent corruption.
- **Crash signatures**: faults in the VS coalescing/free path (`ntdll!Rtlp*Vs*` routines) raised when an encoded `_HEAP_VS_CHUNK_HEADER` fails validation are a strong corruption indicator.
- **Grooming telemetry**: bursts of allocate/free of one specific VS-range size (to shape the free tree) followed by a same-size victim allocation; correlate via ETW heap-trace or EDR allocation tracing.

## Mitigation

- Stay patched: encoded VS headers and tree-based free tracking are part of ongoing Segment Heap hardening; newer builds add checks on the VS free/coalesce paths.
- **HVCI/Memory Integrity** and **CFG/XFG** make the post-corruption pivot to execution far harder.
- High-entropy ASLR (`/HIGHENTROPYVA`) widens the address space the attacker must leak before a faked-header attack is viable.
- For sensitive services, prefer the hardened Segment Heap (vs. legacy NT Heap) so VS encoding and the heap-key requirement apply.

## References

- [Windows 10 Segment Heap Internals — Mark Vincent Yason, Black Hat USA 2016 (white paper, PDF)](https://blackhat.com/docs/us-16/materials/us-16-Yason-Windows-10-Segment-Heap-Internals-wp.pdf)
- [Windows Segment Heap: Attacking the VS Allocator — Bluefrost Security Labs (Ekoparty 2022)](https://labs.bluefrostsecurity.de/blog.html/2022/08/16/windows-segment-heap-attacking-the-vs-allocator/)
- [segment-heap](segment-heap.md)
- [low-fragmentation-heap](low-fragmentation-heap.md)
