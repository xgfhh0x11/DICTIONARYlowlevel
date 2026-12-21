# I/O Ring single-entry overwrite R/W primitive (Win11 22H2)

> Instead of swapping the whole `RegBuffers` array, overwrite a single pointer inside it so one slot of the I/O ring points at an attacker-controlled `IOP_MC_BUFFER_ENTRY` in usermode, upgrading a narrow arbitrary-write (or increment) into full kernel read/write.

## Mechanism

On Win11 22H2+, `RegBuffers` is an *array of pointers* to `IOP_MC_BUFFER_ENTRY` descriptors (pool tag `IrRB`). The kernel resolves a submission's buffer index to `RegBuffers[index]`, then dereferences that pointer to get the descriptor with the `Address`/`Length` used for the transfer.

!!! note
    The whole-array hijack needs you to control the `RegBuffers` pointer field itself, which is often out of reach of a constrained bug (e.g. a heap overflow that only reaches one adjacent allocation, or a write-where that can only flip one pointer). The single-entry variant relaxes this: you only need to overwrite **one element of the pointer array** so that `RegBuffers[k]` points to a fake `IOP_MC_BUFFER_ENTRY` you built in usermode. The same probe-once-trust-forever invariant applies — the descriptor behind that pointer is used verbatim, so its `Address` becomes the kernel R/W target. This is the minimal corruption: a single pointer overwrite (achievable even from an arbitrary-*increment* primitive applied to a pointer's low bytes) yields the `IoRingReadWritePrimitive`.

Because only one entry is hijacked, the rest of the ring stays valid and the object remains usable, which keeps the system stable for repeated reads/writes.

## Walkthrough

1. **Create a ring and register N buffers** with `BuildIoRingRegisterBuffers`, so `RegBuffers` is a kernel array of N pointers and `RegBuffersCount = N`.
2. **Place a fake descriptor in usermode.** Build one `IOP_MC_BUFFER_ENTRY` (`Size=0x80`, `Type=0xC02`, `Address=<kernel target>`, `Length`, `AccessMode=1`, `ReferenceCount=1`) at a known usermode address.
3. **Overwrite one pointer.** Use the bug to write the usermode descriptor address into a single slot `RegBuffers[k]`. With only an arbitrary-*increment*, repeatedly increment the slot until it points where you want (or pre-spray a fake array so the increment lands inside it).
4. **Submit by index k.**
   - `BuildIoRingWriteFile(ring, pipeRef, k, len, ...)` + `SubmitIoRing` -> file bytes are copied to `fake.Address` -> **arbitrary kernel write**.
   - `BuildIoRingReadFile(ring, pipeRef, k, len, ...)` + `SubmitIoRing` -> kernel `fake.Address` bytes are written to the pipe -> **arbitrary kernel read**.
5. **Privilege escalation (data-only).** Read the SYSTEM process token, then arbitrary-write it over the current process's `_EPROCESS.Token`.

??? example "Single-entry overwrite shape"
    ```text
    RegBuffers (kernel) : [ p0 | p1 | ... | pk | ... | pN-1 ]
                                         ^ overwrite this ONE pointer
    pk  ----> fake IOP_MC_BUFFER_ENTRY (usermode): Address = kernel target
    ```

!!! warning
    The fake descriptor must remain mapped and valid for the duration of each submission. Keep `RegBuffersCount` unchanged so index `k` stays in range. If the bug is an increment rather than a write, pre-stage a contiguous usermode fake array so any incremented pointer value still lands on a valid descriptor.

This is exactly the primitive used by CVE-2025-21333: a paged-pool overflow reclaimed next to a `RegBuffers` array lets the exploit overwrite a single entry pointer with a usermode `IOP_MC_BUFFER_ENTRY`, then drive kernel R/W via the I/O ring.

## Detection

Same data-only signature as the array hijack but with minimal corruption: one `RegBuffers` slot now points into usermode. Driver Verifier / Special Pool on the overflowing allocation, plus monitoring for I/O-ring submissions whose resolved buffer address is non-paged kernel memory, are the practical observables. kCFG/HVCI do not block it.

## Mitigation

Patch level matters: Microsoft tightened registered-buffer handling in 22H2/23H2 servicing. Reducing the overflow/write reach so a single pointer slot cannot be reached defeats it; otherwise the small footprint makes this the preferred primitive when a full `RegBuffers` swap is impossible.

## References

- [One I/O Ring to Rule Them All — Yarden Shafir (Windows Internals)](https://windows-internals.com/one-i-o-ring-to-rule-them-all-a-full-read-write-exploit-primitive-on-windows-11/)
- [CVE-2025-21333 PoC — WNF + I/O ring IOP_MC_BUFFER_ENTRY (MrAle98)](https://github.com/MrAle98/CVE-2025-21333-POC)