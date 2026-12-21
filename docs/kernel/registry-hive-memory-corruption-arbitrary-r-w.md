# Registry hive memory corruption -> arbitrary R/W (data-only)

> The generic Project Zero technique for turning *any* Windows registry hive memory corruption into a KASLR bypass and fully reliable arbitrary kernel read/write, then SYSTEM — entirely as a data-only attack, no shellcode.

## Mechanism

!!! note
    Why it works: every cell reference in a hive is a 32-bit *cell index*, and `HvpGetCellPaged` translates it to a virtual address through a page-table-like **cell map** rooted in the `_CMHIVE` structure. Indexes decompose as `[ Storage | Directory | Table | Offset ]`. The translation path historically trusts the index far more than the *release* path (`HvpReleaseCellPaged`) does its bounds check. If an attacker can (a) control the bytes of a `_CM_KEY_VALUE` and (b) defeat the cell-index bounds check, then an ordinary `RegQueryValueEx` / `RegSetValueEx` becomes a read/write at an attacker-chosen offset from the hive — and the cell map can be made to resolve that offset to *arbitrary kernel memory*. No corruption of code pointers or ROP is required: it is a pure data-plane abuse of the hive's own translation machinery.

This is the unifying primitive behind the *Windows Registry Adventure*'s claim that "hive-based memory corruption can be effectively transformed into both a KASLR bypass and a fully reliable arbitrary read/write capability." Any of the hive-cell bugs (e.g. `registry-hive-cell-corruption-lpe`, `registry-hive-corruption-lpe`, `registry-hive-double-fetch-under-memory-pressure`) can feed into it.

## Walkthrough

Starting condition: some bug has given you a hive cell of the wrong type or a controlled `_CM_KEY_VALUE` whose `Data` cell index you can influence.

```
1. Disable the bounds check.
   Corrupt _HHIVE.Storage[].Length to 0xFFFFFFFF so the index
   validation no longer constrains the cell-map walk.

2. Forge resolution structures.
   Plant synthetic _HMAP_ENTRY structures inside the _CMHIVE so that
   crafted out-of-bounds cell indexes resolve to chosen kernel VAs.
```

The cell-index layout that makes this controllable:

```
index = [ Storage (1 bit) | Directory (10) | Table (9) | Offset (12) ]
```

KASLR bypass — the `_CMHIVE` is full of kernel pointers, including registry callback function pointers:

```
GetCellRoutine, ReleaseCellRoutine, Allocate, Free, FileWrite, FileRead
```

Reading any of these through the primitive leaks an `ntoskrnl.exe` address, defeating KASLR. Project Zero #8 shows reaching `_CMHIVE` itself through a self-referential path such as `_CMHIVE.CmRm -> _CM_RM.CmHive -> _CMHIVE`, and computing concrete indexes (e.g. writing `_HHIVE.Storage[1].Length` at index `0xB260338C`).

Arbitrary R/W -> SYSTEM (data-only), conceptual:

```
3. Use the controlled _CM_KEY_VALUE.Data index + forged _HMAP_ENTRY
   to read/write arbitrary kernel addresses via Reg* value APIs.
4. Walk the _EPROCESS list (from nt!KiProcessListHead /
   PsActiveProcessHead) to find System and the attacker process.
5. Copy System's _EPROCESS.Token into the attacker's _EPROCESS.Token.
```

!!! warning
    This is an *illustrative* path drawn from public Project Zero disclosure, not a turnkey exploit. Exact offsets, the `0xB260...` index values, and structure layouts are build-specific and were derived for the author's target; they are shown to convey the shape of the technique, not to be transplanted. Token theft is one of several data-only finishes (others overwrite process privileges or security tokens in place).

Why this primitive is prized: it sidesteps CFG, kCET/shadow-stack, and most exploit mitigations because it never hijacks control flow — it only manipulates kernel *data* using legitimate registry operations as the read/write engine.

## Detection

- The arbitrary-R/W stage drives `_EPROCESS` token edits; EDRs that monitor for token-swap / privilege-field tampering can catch the post-exploitation step even when the trigger is invisible.
- Offline hive integrity checks can spot corrupted `_HHIVE.Storage[].Length` or implausible cell indexes.

## Mitigation

- Patch the underlying trigger bug (the corruption source); the primitive is only reachable once a hive bug grants the initial controlled cell.
- Microsoft has progressively tightened cell-index bounds checking and hive validation across the *Windows Registry Adventure* fix waves.

## References

- [The Windows Registry Adventure #8: Practical exploitation of hive memory corruption](https://projectzero.google/2025/05/the-windows-registry-adventure-8-exploitation.html)
- [The Windows Registry Adventure #5: The regf file format](https://projectzero.google/2024/12/the-windows-registry-adventure-5-regf.html)
- [The Windows Registry Adventure #1: Introduction and research results](https://projectzero.google/2024/04/the-windows-registry-adventure-1.html)
