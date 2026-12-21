# HEVD Type Confusion scenario

> Conceptual catalogue of the HackSys Extreme Vulnerable Driver type-confusion IOCTL: a user-supplied field is later interpreted as a kernel callback function pointer.

## Mechanism

!!! note "The training bug"
    User mode supplies a small object structure (`ObjectID`, `ObjectType`) it
    treats as plain data. The kernel copies it into a kernel object whose layout
    differs: the second member is part of a union later interpreted as a
    `Callback` function pointer. Because the driver copies the field **without
    validating type**, the kernel later performs an indirect call through
    attacker-supplied data.

The boundary is crossed when the kernel invokes the "callback" — control flow
transfers to an attacker-chosen address in kernel context.

## Walkthrough

High-level (Plackyhacker, HEVD repo):

1. Open the device; build the small object buffer placing an attacker-chosen
   address in the field the kernel will treat as the callback pointer.
2. Send it via the type-confusion IOCTL.
3. The kernel allocates its object, copies the confused field, then invokes the
   callback — executing attacker-controlled flow.
4. Finish with token theft (see `eprocess-token-stealing`).

!!! warning "Modern constraint"
    On current targets the callback must point at a legitimate kernel address
    (ROP / data-only) because SMEP/DEP/KASLR prevent pointing directly at user
    shellcode.

## Detection

- Indirect kernel calls landing on user-mode or non-image addresses.
- A driver invoking a callback pointer sourced directly from user input.
- CFG violations on the indirect call.
- IOCTL traffic to the type-confusion control code with crafted structures.

## Mitigation

- Strong typing / tagged unions and validation before treating a field as a
  function pointer.
- **SMEP** + **kCET/CFG** to block calls into user memory or invalid targets.
- **KASLR** to deny easy kernel target resolution; **HVCI**.

## References

- [Plackyhacker — HEVD Type Confusion](https://plackyhacker.github.io/kernel/hevd.html)
- [HackSysExtremeVulnerableDriver (GitHub)](https://github.com/hacksysteam/HackSysExtremeVulnerableDriver)
