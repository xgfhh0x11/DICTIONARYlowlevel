# Convert Write-Where to Write-What-Where via GDI objects

> A Windows kernel exploitation technique that upgrades a limited write-where / arbitrary-increment primitive into a full arbitrary read/write by corrupting GDI bitmap or palette objects.

## Mechanism

!!! note "Why a limited write becomes full R/W"
    Many kernel bugs only give a *constrained* primitive — a fixed value written
    to a controlled address, or an increment. GDI objects make excellent
    "conversion gadgets": a GDI Bitmap's kernel Surface (`SURFOBJ`) carries a
    size field and `pvScan0`, a pointer to the bitmap's first scan line, and the
    benign user-mode APIs `GetBitmapBits` / `SetBitmapBits` read and write memory
    **directly through `pvScan0`**. Overwriting `pvScan0` (or enlarging a bitmap
    so it reaches an adjacent one) turns those well-formed APIs into an arbitrary
    read/write primitive. The same idea applies to GDI `PALETTE` objects via
    `pFirstColor`/`cEntries`. Because the corrupted pointer is *data*, the
    technique is data-only and sidesteps SMEP/SMAP/CFG.

## Walkthrough

Conceptual reproduction drawn from public Windows kernel-exploitation writeups.

1. Allocate GDI bitmaps so two land adjacent — a **manager** bitmap and a
   **worker** bitmap.
2. Leak the bitmaps' kernel addresses via the `GdiSharedHandleTable` in the
   process PEB.
3. Use the bug's limited write to enlarge the first bitmap or overwrite the
   manager's `pvScan0` so it points at the worker's `pvScan0`.
4. **Read:** set the manager's pointer to a target kernel address, then
   `GetBitmapBits` on the worker returns memory there.
5. **Write:** set the manager's pointer to a target, then `SetBitmapBits` on the
   worker writes attacker data there.
6. Walk `_EPROCESS` via `PsInitialSystemProcess` / `ActiveProcessLinks` and copy
   the SYSTEM token over the target process token (see
   [EPROCESS token stealing](eprocess-token-stealing.md)).

??? example "Related conversion gadgets"
    The closely related primitives are the
    [GDI bitmap arbitrary R/W primitive](gdi-bitmap-arbitrary-r-w-primitive.md)
    and the
    [GDI palette object arbitrary R/W primitive](gdi-palette-object-arbitrary-r-w-primitive.md).

## Detection

- Anomalous bitmap/GDI handle churn followed by a standard-user process becoming
  SYSTEM (token-swap telemetry).
- Process token integrity / parent-child anomalies flagged by EDR.
- Kernel crashes / pool-corruption bugchecks tied to GDI / win32k surfaces.
- Suspicious reads of `GdiSharedHandleTable` / PEB by exploit code.
- Win32k / GDI exploit heuristics from AV/EDR.

## Mitigation

- Stay on Windows 10 Anniversary / Creators Update and later, which removed
  kernel-address leakage and `pvScan0` access for low-IL processes and added GDI
  **type isolation**, neutering the classic bitmap/palette primitives.
- Enable HVCI / VBS, Kernel CFG, and type-isolation defenses.
- Enable Win32k system-call filtering / lockdown for sandboxed processes to
  reduce GDI attack surface.
- Run with least privilege and EDR token-tampering detections.
- Keep kernel pool hardening and KASLR mitigations current via patching.

## References

- [Kernel Exploitation: GDI Bitmap Abuse (Win7-10 32/64bit) — fuzzysecurity](https://fuzzysecurity.com/tutorials/expDev/21.html)
