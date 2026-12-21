# Segment Heap

> The modern Windows 10+ native heap (default for many system/Store/Edge processes, opt-in for win32 apps) built from LFH, Variable Size, and backend allocators on top of a page-range tree.

## Mechanism

The Segment Heap is the native user-mode heap implementation introduced in Windows 10. It coexists with the legacy NT Heap and is selected per process: it is the default for Windows apps (UWP/Store) and certain system processes, is enabled for Microsoft Edge, and can be toggled per executable.

!!! note
    The structural fact a defender needs: a single `_SEGMENT_HEAP` front-end dispatches every request to one of three internal allocators purely on **`AllocSize`**, and all three draw their pages from one **backend** that reserves/commits via `NtAllocateVirtualMemory()`. That deterministic size-to-allocator routing is what makes the heap *groomable*: an attacker who can choose allocation sizes can choose which allocator (and therefore which adjacency rules) a victim object is subject to. The three components are the Low Fragmentation Heap (small, bucketed blocks), the Variable Size (VS) allocator, and the backend/large-block allocator. Per the Yason paper, "Variable size (VS) allocation is used for allocations with sizes 1 to 131,072 (0x20000) bytes"; larger requests go straight to the backend, and small sizes are served by an LFH bucket once that bucket is *activated*.

The dispatch logic in `RtlpHpAllocateHeap()` first tries the LFH bucket for the size; if the bucket is not yet activated it "returns -1" and the request falls through to the VS allocator. The backend itself tracks free space with a red-black tree of page ranges (`FreePageRanges`), and VS/LFH subsegments are themselves special backend blocks (a VS subsegment has the `PAGE_RANGE_FLAGS_VS_SUBSEGMENT` (0x20) flag set on its first page-range descriptor).

This is a clean break from the legacy NT Heap's `FreeLists`/`_HEAP_ENTRY` model: headers in the Segment Heap are encoded, free blocks are tracked in trees rather than classic doubly linked unlink lists, and metadata for the LFH and VS contexts lives in the `_SEGMENT_HEAP` structure (`LfhContext`, `VsContext`).

## Walkthrough

High-level, from the public Yason "Windows 10 Segment Heap Internals" white paper:

1. **Heap creation.** `RtlpHpSegHeapCreate()` reserves a region via `NtAllocateVirtualMemory()`; commit size is just the `_SEGMENT_HEAP` structure, and the memory below it ("LFH context extension") is committed lazily as LFH buckets activate.
2. **Allocation routing.** A request with size `S` enters `RtlpHpAllocateHeap()`:

    ```text
    if  S <= LFH-serviceable and bucket active -> LFH
    elif S <= 0x20000                          -> VS allocator
    else                                       -> backend (large block)
    ```

3. **VS best-fit.** `RtlpHpVsContextAllocate()` searches the VS free tree for a best-fit block (key = number of 16-byte units + a memory-cost word), splitting oversized blocks unless the remainder would be `< 0x20` bytes.
4. **LFH activation.** Repeated same-size requests activate the matching LFH bucket, after which those sizes are served from LFH subsegments instead of the VS allocator — a transition an attacker can deliberately trigger to move a victim object into a chosen allocator.

??? example "Enabling/disabling for a binary"
    The paper documents the IFEO knob:

    ```text
    HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\(exe)
        FrontEndHeapDebugOptions = (DWORD)
        Bit 2 (0x04): Disable Segment Heap
        Bit 3 (0x08): Enable Segment Heap
    ```

    This is a *configuration* fact useful for both hardening and for understanding why a given process uses the Segment Heap vs. the NT Heap.

## Detection

- The Segment Heap is not itself an exploit; detection focuses on the corruption that abuses it. Run candidate binaries under **PageHeap / Application Verifier** (gflags) to turn adjacency overflows into immediate access violations.
- **Crash telemetry / WER**: access violations inside `ntdll!Rtlp*Heap*` routines (encoded-header validation failures, VS free-tree or backend page-range tree inconsistencies) are a strong signal of metadata corruption.
- **EDR/ETW**: anomalous bursts of same-size allocations that drive an LFH bucket from inactive to active, or large VS/backend reservations, are consistent with grooming; correlate with the vulnerable process.

## Mitigation

- Keep Windows current — the Segment Heap ships hardened metadata (encoded headers, tree-based free tracking, randomized LFH) and Microsoft tightens these checks over time.
- **HVCI / Memory Integrity** and **CFG** raise the cost of converting a heap corruption into code execution.
- Per-process, the Segment Heap can be force-enabled via the IFEO `FrontEndHeapDebugOptions` bit for binaries that benefit from its hardened layout, or its debug variants enabled during testing.
- Compile with `/DYNAMICBASE` + `/HIGHENTROPYVA` so the heap base benefits from high-entropy ASLR, reducing the value of address predictions.

## References

- [Windows 10 Segment Heap Internals — Mark Vincent Yason, Black Hat USA 2016 (white paper, PDF)](https://blackhat.com/docs/us-16/materials/us-16-Yason-Windows-10-Segment-Heap-Internals-wp.pdf)
- [Windows 10 Segment Heap Internals — Black Hat USA 2016 (session listing)](https://infocondb.org/con/black-hat/black-hat-usa-2016/windows-10-segment-heap-internals)
- [legacy NT Heap](nt-heap.md)
- [low-fragmentation-heap](low-fragmentation-heap.md)
