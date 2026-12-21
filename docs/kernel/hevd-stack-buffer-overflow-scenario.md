# HEVD Stack Buffer Overflow scenario

> Conceptual catalogue of the HackSys Extreme Vulnerable Driver stack-overflow IOCTL: an unchecked copy into a fixed kernel stack buffer overwrites the saved return address.

## Mechanism

!!! note "The training bug"
    HEVD is an intentionally vulnerable Windows/Linux driver built for
    education. Its stack-overflow handler declares a fixed-size kernel stack
    buffer (512 bytes) and copies a user-supplied buffer into it with
    `RtlCopyMemory` using an **attacker-controlled length and no bounds check**.

Because the caller controls both source and size, the copy runs past the buffer
and overwrites the saved return address of the kernel frame. When the function
returns, execution transfers to an attacker-chosen address — the user→kernel
boundary is crossed at `ret`.

## Walkthrough

High-level (XPN, HEVD repo):

1. Open a handle to the device.
2. `DeviceIoControl` with the stack-overflow IOCTL and an oversized buffer.
3. Pad to the saved return address, then overwrite it with a pointer to staged
   token-stealing shellcode.
4. The shellcode walks the process list, copies the SYSTEM token over the
   caller's token (see `eprocess-token-stealing`), then restores
   register/stack state to return cleanly.

!!! warning "Training simplification"
    The basic tutorial works because SMEP is disabled and shellcode lives in
    user memory; real targets require an SMEP bypass / ROP.

## Detection

- Stack-corruption bugchecks (`DRIVER_OVERRAN_STACK_BUFFER`, stack-cookie
  failures).
- Kernel return addresses pointing into user-mode pages.
- A non-privileged process whose token suddenly matches the SYSTEM token.
- Oversized `DeviceIoControl` input buffers to a non-Microsoft driver.

## Mitigation

- Stack canaries (`/GS`) and bounds-checked copies (validate `Size`).
- **SMEP** blocks kernel execution of user pages; **kCET** shadow stacks protect
  return addresses.
- `ProbeForRead` / length validation in the driver; **HVCI** to constrain
  executable kernel memory.

## References

- [Exploiting Windows 10 Kernel Drivers — Stack Overflow (XPN)](https://blog.xpnsec.com/hevd-stack-overflow/)
- [HackSysExtremeVulnerableDriver (GitHub)](https://github.com/hacksysteam/HackSysExtremeVulnerableDriver)
