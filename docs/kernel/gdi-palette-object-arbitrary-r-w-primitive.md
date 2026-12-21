# GDI Palette object arbitrary R/W primitive (pFirstColor/cEntries)

> Conceptual catalogue of how a corrupted Windows kernel GDI `PALETTE` object turns a single write-where bug into a stable arbitrary kernel read/write via the documented `Get/SetPaletteEntries` APIs.

## Mechanism

!!! note "The invariant that breaks"
    A GDI `PALETTE` (`_XEPALOBJ` in the kernel) is a pool-backed object whose
    colour table is described by two attacker-relevant fields: `pFirstColor`
    (a pointer to the entry array) and `cEntries` (the entry count). The
    documented user-mode APIs `GetPaletteEntries` / `SetPaletteEntries` (and
    `AnimatePalette`) exist precisely to copy colour data *into and out of the
    kernel object* on behalf of user mode.

The security boundary is crossed because those trusted copy routines blindly
trust the object's own `pFirstColor`/`cEntries`. If a separate kernel
write-where bug corrupts `pFirstColor` to point at arbitrary kernel memory (or
inflates `cEntries` so in-bounds-looking indices read off the end), the *same*
sanctioned user→kernel copy now reads or writes wherever the attacker aimed it.
No code execution is required: the primitive is built entirely from a corrupted
data pointer plus legitimate API calls.

## Walkthrough

High-level, drawn from public research (SensePost, HITB 2018):

1. **Seed a write primitive.** A pool overflow / write-where bug is used to
   corrupt an adjacent `PALETTE`'s `pFirstColor` or `cEntries`.
2. **Manager + worker pattern.** For reliability a *manager* palette is used to
   overwrite a second *worker* palette's `pFirstColor`. The manager then
   re-aims the worker at any kernel address on demand.
3. **Read/write.** `GetPaletteEntries(worker, ...)` reads kernel memory at the
   aimed address; `SetPaletteEntries(worker, ...)` writes it. Repeating step 2
   makes this a repeatable arbitrary R/W.
4. **Escalate.** Typically used to leak/locate `EPROCESS` and steal the SYSTEM
   token (see `eprocess-token-stealing`).

??? example "Conceptual shape"
    `corrupt(worker.pFirstColor = TARGET); GetPaletteEntries(worker) -> *TARGET`

## Detection

- Processes creating many palettes/bitmaps then issuing tight
  `Set/GetPaletteEntries` loops, especially from a low-integrity / sandboxed
  process.
- `win32k`/`win32kbase` pool-corruption bugchecks referencing `PALETTE`/`SURFACE`.
- Local privilege-escalation behaviour (token swap) following GDI object churn.
- Historic KASLR precursor: reads of `GdiSharedHandleTable` from the PEB.

## Mitigation

- **GDI Type Isolation** (Windows 10 1709+) relocates sensitive GDI pointers
  away from attacker-reachable data buffers, breaking the corruption path
  (see `win32k-type-isolation-mitigation`).
- Removal of the user-mode `GdiSharedHandleTable` kernel-address leak (1607).
- Kernel pool integrity hardening, SMAP, and (Win11) kernel CFG.
- Eliminate the upstream write-where bug that seeds the corruption.

## References

- [Abusing GDI Objects for ring0 Primitives Revolution (SensePost)](https://sensepost.com/blog/2017/abusing-gdi-objects-for-ring0-primitives-revolution/)
- [The Life & Death of Kernel Object Abuse — ElSherei & Kronquist, HITBSecConf 2018 (PDF)](https://conference.hitb.org/hitbsecconf2018ams/materials/D1%20COMMSEC%20-%20Saif%20Elsherei%20and%20Ian%20Kronquist%20-%20The%20Life%20&%20Death%20of%20Kernel%20Object%20Abuse.pdf)
