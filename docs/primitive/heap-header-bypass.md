# Heap header (cookie/encoding) bypass

> Defeat the XOR-encoded Windows NT-heap `_HEAP_ENTRY` header (and freelist/LFH cookies) — usually by leaking the per-heap Encoding value — so a forged chunk header survives validation on free/coalesce.

## Mechanism

!!! note
    On the Windows NT heap each chunk's `_HEAP_ENTRY` header (size, flags,
    SmallTagIndex/checksum) is XOR-encoded with a per-heap, per-process random
    `Encoding` value held in the `_HEAP` structure, and a checksum byte (XOR of the
    leading header bytes) is verified on free. The security boundary is that an
    attacker cannot author a valid header without the secret Encoding. To run an
    unlink-style or freelist attack the forged header must decode to a sane chunk,
    so the attacker must **recover the Encoding** — typically by leaking an adjacent
    encoded header via an OOB read and XORing it against its predictable plaintext.
    The LFH adds a separate `SubSegmentCode` encoding mixing the chunk address, heap
    base and an LFH key; legacy freelists added a SafeUnlink / FreeEntryOffset cookie.

## Walkthrough

Conceptual recipe (from public Windows-heap writeups):

1. Obtain an OOB read into an adjacent chunk's encoded `_HEAP_ENTRY`.
2. Recover the cookie: `Encoding = leaked_header XOR expected_plaintext_header`
   (Size/Flags are predictable for a known allocation).
3. Build the desired plaintext header (e.g. an oversized `Size` spanning chunks,
   valid Flags, matching checksum byte) and XOR-encode it with the recovered
   `Encoding`.
4. Write the encoded forged header over the target chunk's metadata via the
   overflow/OOB write.
5. Trigger `free`/coalesce so the forged header passes validation → chunk overlap /
   UAF / a controlled write for further exploitation.

!!! warning
    Encoding field offsets and the LFH `SubSegmentCode` formula differ across
    Windows builds (x86/x64/wow64); verify against the target.

## Detection

- Enable heap-corruption telemetry: `HeapEnableTerminationOnCorruption`,
  `gflags`/PageHeap, Application Verifier in test.
- Alert on OOB-read patterns adjacent to heap chunks and on heap-validation aborts.
- Watchpoints on the `_HEAP.Encoding` field / unexpected reads of encoded headers.

## Mitigation

- The header encoding + checksum itself (randomised per heap/process) and LFH
  `SubSegmentCode` randomisation; SafeUnlink/FreeList cookie checks.
- Terminate-on-corruption and the modern segment heap hardening.
- ASLR to keep heap base and the Encoding secret; minimise info leaks.

## References

- [Windows 10 x86/wow64 userland heap — Corelan](https://www.corelan.be/index.php/2016/07/05/windows-10-x86wow64-userland-heap/)
- [LazyFragmentationHeap (WCTF 2019) writeup — null2root](http://blog.null2root.org/blog/2020/02/07/LazyFragmentationHeap-WCTF2019-writeup.html)
