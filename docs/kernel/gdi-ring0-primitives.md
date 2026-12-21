# GDI ring0 primitives (Core Security mechanics)

> Conceptual catalogue of the Core Security "Abusing GDI for ring0 exploit primitives" technique: a two-bitmap manager/worker pattern that patches a `SURFOBJ`'s `pvScan0` to obtain controlled kernel read/write.

## Mechanism

!!! note "Why the boundary falls"
    A GDI bitmap is backed by a kernel surface object (`SURFOBJ`) whose member
    `pvScan0` points at the first scanline — the pixel buffer. The user-mode
    APIs `GetBitmapBits` / `SetBitmapBits` copy data to/from whatever `pvScan0`
    references. These APIs are sanctioned user→kernel copies; their safety rests
    entirely on `pvScan0` being a legitimate buffer pointer.

If a memory-corruption bug repoints a worker bitmap's `pvScan0` at arbitrary
kernel memory, `Get/SetBitmapBits` become an arbitrary kernel read and write.
This is the SURFOBJ-patching primitive popularised by Core Security
(Economou/Juarez, Ekoparty 2015 and the 2016 "Reloaded" follow-up) and widely
seen after the Hacking Team leak.

## Walkthrough

High-level, from the public Core Security / SensePost write-ups:

1. **Extend a manager.** From an OOB/overflow primitive, a *manager* bitmap is
   "extended" so a write through it reaches the `pvScan0` of an adjacent
   *worker* bitmap.
2. **Hijack the worker.** The manager overwrites `worker.pvScan0`, then re-aims
   it at any target address on demand.
3. **Controlled R/W.** `Get/SetBitmapBits` on the worker perform the actual
   read/write; the manager retargets the worker between operations.
4. **Defeat KASLR + escalate.** Combined with an info-leak (historically reading
   `GdiSharedHandleTable`) to locate kernel structures, then token theft.

??? example "Quoted shape (Core Security)"
    "The extended Bitmap object can be used as a Manager, to overwrite the
    pvScan0 member of an adjacent Bitmap object, and use the second one as
    Worker."

## Detection

- Sprays of bitmaps followed by tight `Set/GetBitmapBits` loops, particularly
  from low-integrity processes.
- `win32k` pool-corruption bugchecks referencing `SURFACE`/bitmap objects.
- Reads of `GdiSharedHandleTable` (KASLR precursor) from user mode.
- LPE token-swap behaviour after GDI object churn.

## Mitigation

- **GDI Type Isolation** (Windows 10 1709+) separates SURFOBJ pointers from
  attacker-reachable data, breaking the manager→worker `pvScan0` overwrite
  (see `win32k-type-isolation-mitigation`).
- Removal of the `GdiSharedHandleTable` leak (1607) breaks the KASLR step.
- Pool hardening, SMEP/SMAP.

## References

- [Abusing GDI Objects for ring0 Primitives Revolution (SensePost)](https://sensepost.com/blog/2017/abusing-gdi-objects-for-ring0-primitives-revolution/)
- [Abusing GDI for ring0 exploit primitives | CoreLabs (Core Security)](https://www.coresecurity.com/core-labs/articles/abusing-gdi-for-ring0-exploit-primitives)
- [Abusing GDI for ring0 exploit primitives: Evolution (Blue Frost Security)](https://labs.bluefrostsecurity.de/publications/2017/10/02/abusing-gdi-for-ring0-exploit-primitives-evolution/)
