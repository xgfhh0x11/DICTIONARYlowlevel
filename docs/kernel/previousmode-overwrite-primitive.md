# PreviousMode (KTHREAD.PreviousMode) overwrite primitive

> Zeroing the single-byte `PreviousMode` field of the attacking thread's `KTHREAD` makes `NtReadVirtualMemory`/`NtWriteVirtualMemory` skip their `ProbeForRead`/`ProbeForWrite` checks, converting one controlled write into clean arbitrary kernel read/write through ntoskrnl's own APIs.

## Mechanism

Every Windows thread carries a `PreviousMode` byte in `nt!_KTHREAD` (reachable as `KTHREAD.PreviousMode`). It records who issued the current system call: `KernelMode = 0` or `UserMode = 1`.

!!! note
    The trust invariant is: **a syscall entered from user mode must validate every pointer it is handed**, because a malicious user could pass a kernel address. `NtReadVirtualMemory`/`NtWriteVirtualMemory` therefore call `ExGetPreviousMode()` and, when it returns `UserMode`, run `ProbeForRead`/`ProbeForWrite` to confirm the buffers live in user space. When `PreviousMode == KernelMode (0)`, the kernel assumes a trusted in-kernel caller and **skips the probes entirely**. So a single byte decides whether these copy primitives police their arguments. Flip it to `0` and the attacker's own thread can pass *kernel* addresses to `NtReadVirtualMemory`/`NtWriteVirtualMemory`, which then copy to/from arbitrary kernel memory using well-tested ntoskrnl code paths.

This is one of the cleanest Windows kernel R/W techniques: no pool-metadata corruption, no object-lifetime juggling, and the only build-specific detail needed is the `PreviousMode` offset.

## Walkthrough

You need (a) a leak of the current thread's `KTHREAD` (e.g. via `NtQuerySystemInformation(SystemExtendedHandleInformation)` to find the `EPROCESS`/`ETHREAD`), and (b) one write/decrement primitive aimed at `KTHREAD.PreviousMode`.

```c
// 1. Resolve current thread's KTHREAD and the PreviousMode field address.
PVOID kthread = LeakCurrentKTHREAD();
PVOID pmAddr  = (PUCHAR)kthread + PREVIOUSMODE_OFFSET;  // build-specific

// 2a. Direct write-what-where: write a single 0 byte.
ArbitraryWrite(pmAddr, /*value=*/ 0);

// 2b. OR arbitrary decrement: many gadgets (e.g. ObfDereferenceObject-style
//     RefCnt decrement) subtract 1 at (ptr - 0x30); aim ptr = pmAddr + 0x30
//     to flip PreviousMode from 1 -> 0.
```

Once `PreviousMode == 0`, do full kernel R/W with documented syscalls:

```c
// Arbitrary kernel read into a usermode buffer:
NtReadVirtualMemory(GetCurrentProcess(), kernelSrc, userBuf, len, &ret);
// Arbitrary kernel write from a usermode buffer:
NtWriteVirtualMemory(GetCurrentProcess(), kernelDst, userBuf, len, &ret);
```

??? example "Typical follow-on: token swap to SYSTEM"
    With arbitrary R/W, walk `EPROCESS.ActiveProcessLinks` to find PID 4 (`System`), read its `EPROCESS.Token`, and write that token into the attacker's `EPROCESS.Token`. The attacking process is now SYSTEM. See [EPROCESS token stealing](eprocess-token-stealing.md).

!!! warning
    Restore `PreviousMode` to `1` before the thread exits / makes unrelated syscalls — leaving it at `0` can destabilize the process, and modern Windows builds add integrity checks around `PreviousMode`.

## Detection

- EDR/PatchGuard-adjacent checks: a usermode thread whose `KTHREAD.PreviousMode` is `0` while executing in user context is anomalous.
- Monitor for `NtReadVirtualMemory`/`NtWriteVirtualMemory` targeting kernel addresses.

## Mitigation

- Microsoft has hardened `PreviousMode` usage over time and prefers it not be the sole gate; HVCI/VBS and kCFG raise the bar for the *initial* write primitive needed to reach it.
- Kernel CFG and read-only/guarded structures aim to keep arbitrary-write primitives from reaching `KTHREAD` cleanly.

## References

- [Connor McGarr — Windows Kernel Exploitation: Arbitrary Overwrites (Write-What-Where)](https://connormcgarr.github.io/Kernel-Exploitation-2/)
- [PreviousMode — Microsoft Learn](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/previousmode)
- [PreviousMode Manipulation — KernelSight](https://splintersfury.github.io/KernelSight/primitives/exploitation/previous-mode-manipulation/)
