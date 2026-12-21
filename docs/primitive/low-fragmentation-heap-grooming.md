# Low Fragmentation Heap (LFH) grooming

> Shape the Windows LFH front-end allocator so that same-size allocations land at predictable, attacker-chosen positions inside an LFH subsegment, defeating (or working around) the bucket randomization to place a corruption target adjacent to a controllable object.

## Mechanism

!!! note "Invariant abused"
    The LFH is the Windows front-end allocator that services frequent, equal-size requests. A size class is **not** served by the LFH until it has been "heated up": roughly **18 consecutive allocations of the same size** activate (bucket-enable) that size class, after which requests are carved from LFH *subsegments* — arrays of fixed-size *userblocks* tracked by a per-subsegment bitmap.

    To resist deterministic grooming, modern LFH randomizes which free slot a request gets. The allocator keeps `RtlpLowFragHeapRandomData` (a 0x100-byte table of random bytes) and a running index; the bitmap search for a free chunk starts from a position derived from that random data. Pre-RS3 builds advanced the index predictably (only re-seeding via `RtlpHeapGenerateRandomValue32()` on wrap / MSB==LSB), so the *next* slot in a `alloc → free → alloc` cycle was the **same** slot. That determinism is exactly what grooming exploits: once a size class is LFH-active and the index is in a known state, the attacker can predict whether the next allocation falls before or after a previously placed object, and thus build adjacency.

## Walkthrough

Grooming an LFH bucket to obtain a victim object immediately followed by a controllable object:

```c
// 1. Heat the bucket: force LFH activation for size S (~18 allocs).
for (int i = 0; i < 24; i++) spray[i] = HeapAlloc(h, 0, S);

// 2. Defragment: free a long run so the subsegment is mostly free,
//    leaving the bitmap/index in a known state.
for (int i = 0; i < 24; i++) HeapFree(h, 0, spray[i]);

// 3. Re-spray to fill the subsegment densely with placeholder objects.
for (int i = 0; i < N; i++) holes[i] = HeapAlloc(h, 0, S);

// 4. Punch a hole and immediately reclaim it with the victim, then
//    the adjacent slot with the controllable object.
HeapFree(h, 0, holes[k]);
victim   = HeapAlloc(h, 0, S);   // lands in the freed slot
HeapFree(h, 0, holes[k+1]);
attacker = HeapAlloc(h, 0, S);   // lands adjacent on vulnerable builds
```

The Deterministic_LFH research shows the core observation: on affected builds a `malloc → free → malloc` of the same size returns *the exact same chunk*, because the random search position resumes from the identical bitmap offset.

??? example "Observing LFH activation in WinDbg"
    ```
    0:000> !heap -s
    0:000> dt _HEAP_SUBSEGMENT      // UserBlocks, BlockSize, BlockCount
    0:000> dt _HEAP_USERDATA_HEADER // BusyBitmap (the per-subsegment free map)
    ```
    Before ~18 same-size allocations the size class is serviced from the
    backend (`_HEAP_ENTRY` chunks); after activation, allocations come from a
    `_HEAP_SUBSEGMENT`'s userblocks array and the `BusyBitmap` flips bits.

!!! warning "Footguns"
    - LFH only kicks in for sizes the backend has seen churn on; one-shot allocations never use it. You must heat the exact byte size (rounded to the LFH granularity bucket), not an approximate size.
    - On Windows 10 build **16179+** the search position is re-randomized on *every* allocation via `RtlpHeapGenerateRandomValue32()`, so the naive "same chunk back" determinism is gone — grooming becomes probabilistic (spray heavily, accept a success rate) rather than guaranteed.
    - LFH also XOR-encodes block headers with a per-subsegment cookie; blind header corruption fails the encoding check on free.
    - Subsegments fill and a *new* subsegment is allocated at a fresh (random) base; cross-subsegment adjacency is not controllable, so keep the spray within one subsegment's `BlockCount`.

## Detection

Page-heap / Application Verifier (`gflags`) replaces the LFH with guard-page allocations and catches the underlying overflow. ETW heap events and `!heap -p` in WinDbg expose abnormal allocation/free churn characteristic of grooming sprays. EMET/Win10 heap integrity checks trip on encoded-header corruption.

## Mitigation

The randomized LFH (bitmap-offset randomization seeded from `RtlpLowFragHeapRandomData`, re-randomized per allocation on RS3+), per-subsegment header XOR cookies, and the Segment Heap front-end (with its own randomized backend) all degrade deterministic placement. Defenders should prefer the Segment Heap, enable heap-termination-on-corruption, and use guard allocations for security-sensitive object pools.

## References

- [saaramar/Deterministic_LFH — LFH internals and deterministic grooming](https://github.com/saaramar/Deterministic_LFH)
- [Low Fragmentation Heap (LFH) Exploitation – Windows 10 Userspace (Saar Amar)](https://github.com/peleghd/Windows-10-Exploitation/blob/master/Low_Fragmentation_Heap_(LFH)_Exploitation_-_Windows_10_Userspace_by_Saar_Amar.pdf)
- [Microsoft Learn — Low-fragmentation Heap (Win32)](https://learn.microsoft.com/en-us/windows/win32/memory/low-fragmentation-heap)
