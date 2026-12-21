# I/O Ring (_IORING_OBJECT) RegBuffers arbitrary R/W primitive

> Overwriting an `_IORING_OBJECT`'s `RegBuffers` pointer (and `RegBuffersCount`) with a fake array of `IOP_MC_BUFFER_ENTRY` structures turns one kernel write into a full arbitrary read/write primitive, because registered I/O-ring buffers are trusted by index and never re-probed.

## Mechanism

Windows 11's I/O ring (`NtCreateIoRing` / the `CreateIoRing` API) lets a process pre-register buffers once and then reference them by index in later submission-queue entries. The kernel object `_IORING_OBJECT` holds `RegBuffers` (pointer to the kernel-side buffer-descriptor array) and `RegBuffersCount`.

!!! note
    The exploitable invariant is **probe-once, trust-forever**. When `BuildIoRingRegisterBuffers` registers buffers, the kernel validates the user array and copies it into a kernel pool allocation pointed to by `RegBuffers`. On every later read/write submission, the kernel takes the caller's buffer *index*, walks to `RegBuffers[index]`, and uses the `Address`/`Length` stored there **without re-probing** — it assumes anything reachable from `RegBuffers` was already vetted at registration time. So if an attacker can swap `RegBuffers` to point at a fake array (and set `RegBuffersCount` high enough to make the index valid), the kernel will read or write arbitrary `Address` values the attacker placed in the fake `IOP_MC_BUFFER_ENTRY` descriptors. One controlled write to the `RegBuffers` field is amplified into unlimited R/W.

Each descriptor is an `IOP_MC_BUFFER_ENTRY` (Win11 22H2+, build 22610+) with fields including `Address` (target), `Length`, `Type` (`0xC02`), `Size` (`0x80`), `AccessMode` (1) and `ReferenceCount` (1). A read I/O against the fake entry writes kernel data *out*; a write I/O reads attacker data *into* the kernel — i.e. the operation direction is inverted relative to "read/write."

## Walkthrough

1. **Create the ring and leak its address.** `CreateIoRing(...)` then enumerate the `_IORING_OBJECT` via `NtQuerySystemInformation(SystemHandleInformation)` to recover the kernel address of the object.
2. **Build a fake descriptor array in usermode.** Allocate a page of `IOP_MC_BUFFER_ENTRY` entries; set each `Address` to a kernel target, `Length` to the transfer size, `Type=0xC02`, `Size=0x80`, `AccessMode=1`, `ReferenceCount=1`.
3. **Hijack the pointer.** Use the bug's arbitrary/limited write to overwrite `IoRing->RegBuffers` with the usermode array address and raise `IoRing->RegBuffersCount` so the chosen index is in range.
4. **Drive I/O.** Queue submission entries with `BuildIoRingReadFile` / `BuildIoRingWriteFile` referencing the fake buffer by index, then `NtSubmitIoRing` (`SubmitIoRing`). A *write-file* op reads from the file into `Address` -> **arbitrary kernel write**; a *read-file* op writes kernel `Address` to the file -> **arbitrary kernel read**. Named pipes are the usual file backend so nothing touches disk.

??? example "Fake IOP_MC_BUFFER_ENTRY (conceptual)"
    ```c
    typedef struct _IOP_MC_BUFFER_ENTRY {
        ULONG  Size;          // 0x80
        ULONG  Type;          // 0xC02
        PVOID  Address;       // <-- arbitrary kernel target
        SIZE_T Length;        // transfer size
        ULONG  AccessMode;    // 1
        ULONG  ReferenceCount;// 1
    } IOP_MC_BUFFER_ENTRY;

    // After RegBuffers -> &fakeArray and RegBuffersCount = N:
    BuildIoRingWriteFile(ring, fileRef, /*bufferIndex=*/0, len, 0, 0, flags);
    SubmitIoRing(ring, 1, 0, NULL);   // file bytes land at fakeArray[0].Address
    ```

!!! warning
    The fake array and its addresses are validated only by their presence behind `RegBuffers`; if `RegBuffersCount` is left too small the index check fails and the op is rejected. The technique requires the `_IORING_OBJECT` kernel address, so pair it with a handle-table leak (`NtQuerySystemInformation`) before the write.

Typical post-exploitation use: read `_KPROCESS`/`_EPROCESS` of the current and SYSTEM processes, then arbitrary-write the SYSTEM `_EX_FAST_REF` token over the current process's `Token`, yielding SYSTEM.

## Detection

The behavioral signature is an I/O ring that registers buffers, then issues read/write submissions whose effective target addresses fall in kernel space. HVCI/kCFG do not stop this data-only primitive. EDR can flag `NtQuerySystemInformation(SystemHandleInformation)` immediately followed by I/O-ring submissions whose backing file is an anonymous named pipe.

## Mitigation

Microsoft hardened the I/O ring path (e.g. moving/validating `RegBuffers` handling and restricting registered-buffer trust) in later 22H2/23H2 servicing. The single-entry variant survives where the whole-array swap is blocked. Defense-in-depth: restrict unprivileged creation of large numbers of I/O rings and monitor for the leak+submit pattern.

## References

- [One I/O Ring to Rule Them All — Yarden Shafir (Windows Internals)](https://windows-internals.com/one-i-o-ring-to-rule-them-all-a-full-read-write-exploit-primitive-on-windows-11/)
- [collateral-damage — I/O Ring exploitation (DeepWiki, exploits-forsale)](https://deepwiki.com/exploits-forsale/collateral-damage/4.4-io-ring-exploitation)