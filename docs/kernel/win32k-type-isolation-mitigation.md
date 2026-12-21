# Win32k Type Isolation mitigation (and bypass)

> A Windows 10 1709 mitigation that splits GDI `SURFACE`/Bitmap allocations so corrupted bitmaps can no longer be groomed into adjacent attacker-readable headers.

## Mechanism

!!! note "Invariant being defended"
    Before Windows 10 1709 (Fall Creators Update), a GDI Bitmap was a single kernel
    allocation: the `SURFACE` header and the pixel-data buffer lived contiguously, big
    enough to hold both. That contiguity is exactly what made Bitmaps the universal
    exploitation target — almost any limited memory-corruption primitive (overwrite of
    `sizlBitmap` width/height, an adjacent OOB write, etc.) could be turned into a full
    kernel read/write by overlapping one bitmap's data buffer onto the next bitmap's
    header and then driving reads/writes through `GetBitmapBits`/`SetBitmapBits`.

    **Type Isolation breaks that invariant by separating the two allocations.** The
    `SURFACE` header is moved out of the general session pool into a dedicated,
    bitmap-tracked region (Section Views), while the pixel data buffer stays in
    `PagedPoolSession`. A controlled bitmap-vs-bitmap "header immediately follows data"
    grooming layout is no longer achievable, so a corrupted data buffer can no longer
    reach a neighbouring `SURFACE` header.

## Walkthrough

High-level structure, as reverse-engineered publicly (Quarkslab, build 10.0.16288.1):

- The header allocator is built from a small set of cooperating objects:
  `CTypeIsolation` (a doubly-linked list head), `CSectionEntry` (manages a batch of
  headers backed by a Section object), and `CSectionBitmapAllocator` (tracks busy/free
  slots via an `RTL_BITMAP`).
- Each `CSectionEntry` owns a Section divided into fixed-size Views; Views are committed
  on demand (`MmCommitSessionMappedView`) and slots are marked busy with `RtlSetBit`
  after `RtlFindClearBits` locates a free slot.
- The allocator XOR-obfuscates some of its internal pointers (View / bitmap) with a
  per-allocator random key, raising the cost of forging allocator metadata.

??? example "Conceptual effect on a classic bitmap spray"
    ```text
    Pre-1709 (vulnerable layout):
        [ SURFACE hdr | pixel data ][ SURFACE hdr | pixel data ] ...
                       ^-- OOB write past data reaches next header

    1709+ Type Isolation:
        Section View region:  [ hdr ][ hdr ][ hdr ] ...   (tracked by RTL_BITMAP)
        PagedPoolSession:     [ pixel data ] [ pixel data ] ...
        -> data overflow no longer lands on a header
    ```

!!! warning "Not a universal fix"
    Type Isolation specifically removes the *Bitmap-as-target* commodity technique. It
    does **not** remove the underlying corruption bug, and researchers shifted to other
    GDI primitives (notably Palette objects) and to win32k-specific objects (`tagWND`
    extra bytes). Treat it as raising the bar, not closing the class.

## Detection

- This is a build-in mitigation, so the strongest "detection" is **patch/build state**:
  confirm hosts run Windows 10 1709 or later where header isolation is present.
- EDR/behavioural signals for the *techniques it pushes attackers toward*: bursts of GDI
  object creation (`CreateBitmap`, `CreatePalette`) from a non-graphical / non-interactive
  process, immediately followed by `GetBitmapBits`/`SetBitmapBits` or palette
  `Get/SetPaletteEntries` against unexpected handles.
- Kernel-pool telemetry: large numbers of session-pool allocations with bitmap tags from
  one process, a common grooming precursor.

## Mitigation

- Stay on a supported Windows build (1709+) so Type Isolation is in effect; it ships
  enabled and is not optional configuration.
- Pair with the broader win32k surface reduction: enable the **Win32k system-call
  filtering** process-mitigation policy for processes that do not need GDI/USER, which
  removes access to the attack surface entirely.
- Defence-in-depth: HVCI/VBS, supervisor-mode protections (SMEP/SMAP), and pool
  hardening all reduce the value of any residual GDI primitive.

## References

- [Reverse Engineering the Win32k Type Isolation Mitigation — Quarkslab](https://blog.quarkslab.com/reverse-engineering-the-win32k-type-isolation-mitigation.html)
- [TypeIsolationDbg WinDbg extension — F. Falcon](https://github.com/fdfalcon/TypeIsolationDbg)
- [Inside Win32k Exploitation, Part 1 — Palo Alto Unit 42](https://unit42.paloaltonetworks.com/win32k-analysis-part-1/)

## See also

- [gdi-bitmap-arbitrary-r-w-primitive.md](gdi-bitmap-arbitrary-r-w-primitive.md)
- [gdi-palette-object-arbitrary-r-w-primitive.md](gdi-palette-object-arbitrary-r-w-primitive.md)
- [gdi-ring0-primitives.md](gdi-ring0-primitives.md)
