# HEVD Arbitrary Write (Write-What-Where) scenario

> Conceptual catalogue of the HackSys Extreme Vulnerable Driver write-what-where IOCTL: an unchecked `*(Where) = *(What)` lets the caller write controlled data to a controlled kernel address.

## Mechanism

!!! note "The training bug"
    The HEVD handler performs `*(Where) = *(What)` — a write of
    attacker-controlled data to an attacker-controlled address — **without
    validating that the destination lies in user mode**. The related *Arbitrary
    Increment* variant increments a value at a chosen address; chained
    increments can synthesise a controlled value/pointer, upgrading a
    constrained increment into a full write-where.

The boundary is crossed because a single unchecked pointer write into kernel
space lets the caller overwrite a security-relevant pointer or table entry.

## Walkthrough

High-level (Connor McGarr, HEVD repo):

1. **Resolve target.** Enumerate the kernel/driver base (`EnumDeviceDrivers`),
   load `ntoskrnl` locally, resolve the chosen target symbol.
2. **Write.** Use the IOCTL to write a pointer-to-payload into a kernel target —
   classically the `HalDispatchTable` slot (see
   `haldispatchtable-hijack-via-ntqueryintervalprofile`).
3. **Trigger.** Invoke the corresponding API (`NtQueryIntervalProfile`) to
   execute. On modern systems the same primitive can instead overwrite
   page-table/permission data to reach R/W, then steal a token.

## Detection

- Kernel writes to known sensitive tables (`HalDispatchTable`, IDT/SSDT-adjacent
  structures) from a driver servicing user IOCTLs.
- A function-pointer-table modification immediately followed by the matching
  trigger syscall.
- Integrity-monitor alerts on read-only kernel data changing.

## Mitigation

- Validate destination pointers (`ProbeForWrite`, enforce user-mode range).
- Make sensitive dispatch tables read-only; **PatchGuard/KPP** monitoring.
- **SMEP** + **HVCI** so the eventual pointer cannot reference executable user
  memory; **CFG/kCET** on indirect calls.

## References

- [Windows Kernel Exploitation — Arbitrary Overwrites (Write-What-Where) (Connor McGarr)](https://connormcgarr.github.io/Kernel-Exploitation-2/)
- [HackSysExtremeVulnerableDriver (GitHub)](https://github.com/hacksysteam/HackSysExtremeVulnerableDriver)
