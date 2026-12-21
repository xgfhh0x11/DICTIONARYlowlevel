# HEVD Use-After-Free scenario

> The HackSys Extreme Vulnerable Driver frees its UAF object but never nulls the global pointer, so reclaiming the freed NonPagedPool chunk with a same-size fake object lets the driver call a controlled function pointer.

## Mechanism

HEVD allocates a small object on the NonPagedPool with `ExAllocatePoolWithTag`, stores its address in a global (`g_UseAfterFreeObject`), and saves a `Callback` function pointer inside it. The "use" IOCTL dereferences that global and, if the embedded `Callback` is non-NULL, calls it.

!!! note
    The bug is a missing invariant on free: `FreeUaFObjectNonPagedPool` calls `ExFreePoolWithTag` but **does not set `g_UseAfterFreeObject = NULL`**. The global is now a dangling pointer to a freed chunk. The pool allocator is allowed to hand that exact chunk back to the next allocation request of the same size class. If the attacker can make a *controlled* allocation land on that freed address before the "use" IOCTL runs, the driver reads the `Callback` field out of attacker-controlled bytes and `call`s it. UAF here is really a free-list reuse race: whoever reclaims the chunk owns the object's contents, including the function pointer the kernel will trust.

The reclaim object is the same size as the UAF object so it falls into the same pool bucket / Low-Fragmentation-Heap bucket, guaranteeing the allocator can satisfy it from the just-freed chunk.

## Walkthrough

The four IOCTLs (Windows 10/11 x64 build of HEVD; codes differ slightly per build — these are the classic x86 values):

| Action | IOCTL |
|---|---|
| `AllocateUaFObjectNonPagedPool` | `0x222013` |
| `UseUaFObjectNonPagedPool` | `0x222017` |
| `FreeUaFObjectNonPagedPool` | `0x22201B` |
| `AllocateFakeObjectNonPagedPool` | `0x22201F` |

The UAF object is `0x60` bytes total (`0x58` payload + pool header); the `Callback` function pointer sits at the start of the object so it is the first thing `UseUaFObjectNonPagedPool` dereferences.

Exploit sequence:

1. **Groom.** Spray the NonPagedPool with many `0x60`-byte objects, then free every other one so the target bucket is full of attacker-controlled holes. Classic spray vehicles: `NtAllocateReserveObject` (`IoCompletionReserve`, "IoCo") or named-pipe attribute / pipe-queue entries — any object you can size to `0x60`.
2. **Allocate** the UAF object: `DeviceIoControl(hHevd, 0x222013, ...)`. Driver prints "Use After Free Object Allocated".
3. **Free** it: `DeviceIoControl(hHevd, 0x22201B, ...)`. `g_UseAfterFreeObject` is now dangling.
4. **Reclaim.** Immediately spray same-size fake objects with `AllocateFakeObjectNonPagedPool` (`0x22201F`), copying a buffer whose first 8 bytes are your `Callback` value (point it at a usermode shellcode page that runs a token-steal, or at a ROP pivot under SMEP).
5. **Trigger.** `DeviceIoControl(hHevd, 0x222017, ...)`. The driver reads the now-controlled `Callback` and calls it in kernel context.

??? example "Expected driver debug output (DbgView)"
    ```
    [+] Use After Free Object Allocated: 0xFFFFA00C12345000
    [+] Pool Tag: Hack
    [+] Pool Type: NonPagedPool
    [+] Freeing UaF Object
    [+] Fake Object Allocated: 0xFFFFA00C12345000   <-- same address reclaimed
    [+] Using UaF Object
    [+] Callback: 0x00000001401000   <-- attacker-controlled pointer
    ```

!!! warning
    Under SMEP/SMAP and kCFG the `Callback` cannot point straight at usermode shellcode. Convert the controlled call into a stack pivot + ROP, or use a data-only token-stealing payload. On modern builds the global may be nulled in some variants — confirm the exact HEVD revision before relying on the dangling pointer.

## Detection

EDR / Driver Verifier with Special Pool catches the access to a freed chunk (use-after-free) on the "use" path. The behavioral signature is a tight `allocate → free → spray → ioctl` loop against `\\.\HackSysExtremeVulnerableDriver` and an indirect `call` from a driver to a usermode or freshly-sprayed address.

## Mitigation

Driver Verifier (Special Pool, force pending I/O) makes the freed chunk page-protected so the UAF faults instead of reclaiming silently. The real fix is to NULL the pointer on free (`g_UseAfterFreeObject = NULL`). SMEP/SMAP, kCFG, and HVCI raise the cost of turning the controlled call into code execution.

## References

- [HackSys Extreme Vulnerable Driver (GitHub)](https://github.com/hacksysteam/HackSysExtremeVulnerableDriver)
- [HEVD Exploits — Windows Use-After-Free (h0mbre)](https://h0mbre.github.io/HEVD_Use_After_Free_32bit/)
- [Windows Kernel Exploitation — HEVD x64 Use-After-Free (vulndev.io)](https://vulndev.io/2022/07/14/windows-kernel-exploitation-hevd-x64-use-after-free/)
