# BYOVD - Lenovo driver arbitrary R/W (CVE-2025-8061)

> Abusing Lenovo's signed `LnvMSRIO.sys` Dispatcher driver to gain arbitrary MSR and physical-memory access from user mode, then escalate to SYSTEM.

## Mechanism

!!! note "Why a signed driver becomes a privilege oracle"
    Bring-Your-Own-Vulnerable-Driver (BYOVD) does not require finding a *new* kernel bug. It leans on the fact that a **validly Authenticode-signed** kernel driver already loads on a default Windows install, and that the driver exposes powerful primitives through its IOCTL interface **without checking the caller's privileges**.

    Lenovo's `LnvMSRIO.sys` (the "Dispatcher" driver, versions up to v3.1.0.36) registers a device object reachable as `\\.\WinMsrDev`. Any process that can `CreateFile` that device may issue IOCTLs that drive `MmMapIoSpace()` (physical memory map) and the `__readmsr`/`__writemsr` intrinsics. Because the driver runs in ring 0, these become an **unauthenticated arbitrary kernel read/write** and **arbitrary MSR access** for any local user.

    The decisive invariant: model-specific registers like `IA32_LSTAR (0xC0000082)` hold the kernel-side syscall entry pointer (`KiSystemCall64`). If you can both *read* and *write* that MSR from user mode, you can leak the kernel base (defeating KASLR) and redirect every `syscall` to your own code.

## Walkthrough

The four IOCTLs exposed by the driver:

| IOCTL Code   | Primitive                                  |
|--------------|--------------------------------------------|
| `0x9c406104` | Physical memory **read** via `MmMapIoSpace()` |
| `0x9c40a108` | Physical memory **write** via `MmMapIoSpace()` |
| `0x9c402084` | MSR **read** via `__rdmsr`                  |
| `0x9c402088` | MSR **write** via `__wrmsr`                 |

**1. Open the device:**

```c
HANDLE h = CreateFileA("\\\\.\\WinMsrDev",
                       GENERIC_READ | GENERIC_WRITE,
                       0, NULL, OPEN_EXISTING, 0, NULL);
```

**2. Leak the kernel base (KASLR bypass).** Read `IA32_LSTAR` via IOCTL `0x9c402084`. The MSR holds the runtime address of `KiSystemCall64`; subtract its static offset to recover the image base:

```text
Kernel_Base = MSR(IA32_LSTAR) - 0x6b8740
```

??? example "Token-stealing payload outline"
    With a kernel base known, the exploit overwrites `IA32_LSTAR` (IOCTL `0x9c402088`) so the next `syscall` lands on attacker shellcode. The shellcode:

    - Walks the `EPROCESS` `ActiveProcessLinks` list to locate PID 4 (the System process).
    - Reads the System token at `EPROCESS+0x248` and masks the low bits with `0xf0`.
    - Copies that token into the current process's `EPROCESS`, granting SYSTEM.

    Returning to user mode is staged with ROP gadgets located by offset from the leaked base (e.g. `swapgs ; iretq`, `pop rcx ; ret`, `mov cr4, rcx ; ret`, `swapgs ; sysret`). Offsets are build-specific and must be resolved against the actual `ntoskrnl.exe` on the target.

!!! warning
    `IA32_LSTAR` is a *global* CPU register: redirecting it affects **every** core's syscall entry. A reliable exploit pins execution to a single logical CPU, restores the original `LSTAR` immediately after the payload runs, and keeps the corruption window minimal to avoid bugchecking the box.

## Detection

- Driver-load telemetry: alert on `LnvMSRIO.sys` (or any MSR/physmem driver) loading on a host where it is not part of an installed Lenovo utility.
- Microsoft's recommended **vulnerable driver blocklist** (WDAC / HVCI) ships hashes for known-abused drivers; ensure it is enabled and current.
- Sysmon Event ID 6 (driver loaded) plus handle-open auditing on unusual `\\.\WinMsrDev` opens by non-vendor processes.

## Mitigation

- Update the Lenovo Dispatcher driver to **v3.1.0.41 or later** (Lenovo advisory LEN-200860), which adds access checks.
- Enable HVCI / Memory Integrity and the Microsoft vulnerable-driver blocklist so unpatched copies cannot load.
- Restrict driver installation; remove unused OEM utilities that pull in MSR/physmem drivers.

## References

- [BYOVD to the next level (part 1) — exploiting a vulnerable driver (CVE-2025-8061), Quarkslab](https://blog.quarkslab.com/exploiting-lenovo-driver-cve-2025-8061.html)
- [BYOVD to the next level (part 2) — rootkit like it's 2025, Quarkslab](https://blog.quarkslab.com/exploiting-lenovo-driver-cve-2025-8061_part2.html)
