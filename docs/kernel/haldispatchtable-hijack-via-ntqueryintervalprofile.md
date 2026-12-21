# HalDispatchTable hijack via NtQueryIntervalProfile

> Conceptual catalogue of the canonical Windows write-what-where execution target: poison a `HalDispatchTable` slot, then trigger the indirect call through `NtQueryIntervalProfile`.

## Mechanism

!!! note "The trusted pointer that gets poisoned"
    `HalDispatchTable` is a kernel function-pointer table. The slot at
    `HalDispatchTable+0x8` (x64; `+0x4` on x86) holds a pointer that is reached
    indirectly: the user-callable syscall `NtQueryIntervalProfile` calls
    `KeQueryIntervalProfile`, which dereferences and *calls* that slot
    (historically `hal!HaliQuerySystemInformation`).

This is not a bug in itself — it is the favourite *target* for a separate
write-what-where primitive. The boundary is crossed because an attacker who can
write one pointer into that slot gains a clean, user-triggerable transfer of
control into kernel mode by simply invoking a documented syscall.

## Walkthrough

High-level, from public HEVD write-ups (Connor McGarr et al.):

1. **Resolve the target.** Locate `ntoskrnl`/HAL base from user mode
   (`EnumDeviceDrivers`), load the image locally, resolve the
   `HalDispatchTable` slot address.
2. **Write the pointer.** Use the write-what-where primitive (see
   `hevd-arbitrary-write-scenario`) to overwrite the slot with a pointer to a
   staged payload (or a controlled pivot on modern systems).
3. **Trigger.** Call `NtQueryIntervalProfile` from user mode; the kernel makes
   the indirect call through the poisoned slot.
4. **Cleanup.** Restore the original slot value for stability; the payload
   performs token theft.

## Detection

- Any write to `HalDispatchTable` entries (normally static) immediately followed
  by an `NtQueryIntervalProfile` call.
- PatchGuard/KPP detection of `HalDispatchTable` modification.
- Indirect call from `KeQueryIntervalProfile` resolving to user-mode or
  non-image memory.

## Mitigation

- **PatchGuard/KPP** protects `HalDispatchTable`.
- **SMEP**, kernel **CFG/kCET** so the poisoned pointer cannot reference user
  shellcode or an invalid target.
- **KASLR** raises the cost of locating the table.
- Remove the upstream write-what-where bug (see
  `convert-write-where-to-write-what-where-via-gdi-objects`).

## References

- [Exploit Development: Windows Kernel Exploitation — Arbitrary Overwrites (Write-What-Where) (Connor McGarr)](https://connormcgarr.github.io/Kernel-Exploitation-2/)
- [HackSysExtremeVulnerableDriver (GitHub)](https://github.com/hacksysteam/HackSysExtremeVulnerableDriver)
