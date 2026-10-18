# ARM Privileged Access Never

> Armv8.1 PAN: when `PSTATE.PAN=1`, privileged (EL1) data accesses to user-accessible (EL0) memory fault — the AArch64 analogue of x86 SMAP, blocking ret2usr-style data abuse.

## Mechanism

!!! note "Why it works"
    Many kernel exploits trick the kernel into reading or writing a **user-mode
    address** it controls — a fake structure in userspace, a user buffer the
    kernel dereferences directly. PAN forbids that by default.

    With **PSTATE.PAN = 1**, "privileged read and write accesses to addresses
    accessible at EL0" are **disabled**; such an access raises a **Permission
    fault**. Legitimate user access must temporarily clear PAN through the kernel's
    `uaccess` helpers (the moral equivalent of `stac`/`clac` on x86 SMAP).

    To make the protection automatic, **SCTLR_EL1.SPAN** (bit 23) controls
    re-arming: with SPAN=0, "PSTATE.PAN is set to 1 on taking an exception to
    EL1", so every kernel entry starts with user access denied. The invariant:
    *the kernel may touch user memory only through an explicit, audited window* —
    any stray EL1 dereference of an EL0 address faults.

## Walkthrough

PAN is kernel infrastructure; you operate and observe it.

**1. Confirm support / enablement.**

```text
$ zcat /proc/config.gz | grep ARM64_PAN
CONFIG_ARM64_PAN=y
# software fallback for cores without HW PAN:
# CONFIG_ARM64_SW_TTBR0_PAN=y
```

The kernel detects the feature at boot (`ARM64_HAS_PAN` cpufeature) and patches
in the hardware path via `ALTERNATIVE`.

**2. The uaccess window (conceptual kernel path).** A `copy_to_user` brackets the
user access between PAN toggles:

```text
uaccess_enable_privileged()    ->  __uaccess_disable_hw_pan()  ; clear PSTATE.PAN
    ... copy bytes to/from the user pointer ...
uaccess_disable_privileged()   ->  __uaccess_enable_hw_pan()   ; set PSTATE.PAN
```

(Note the inversion: *enabling* user access *disables* hardware PAN.)
`SET_PSTATE_PAN(1/0)` emits the `MSR PAN, #imm` form.

**3. Observe a bypass attempt fault.** A kernel bug that dereferences an
attacker-supplied EL0 address **outside** a uaccess window — e.g. jumping to or
reading a userland fake object — takes a Permission fault at EL1 instead of
quietly using attacker-controlled memory.

!!! warning "PAN ≠ PXN"
    PAN stops privileged **data** access to user memory; it does not stop
    instruction fetch from user pages — that is
    [PXN](arm-privileged-execute-never.md)'s job. Both are needed to fully close
    ret2usr. PAN is bypassed if the exploit can run inside a legitimate uaccess
    window or pivot into a kernel-resident copy of its payload.

## Mitigation

(*Residual risk / bypass.*) Attacks that avoid user pointers entirely — placing
payloads in kernel-mapped memory such as the
physmap/direct map — sidestep PAN, just
as they sidestep SMAP.

## References

- LWN. *arm64: Add support for Privileged Access Never.* —
  <https://lwn.net/Articles/651614/>
- torvalds/linux. *arch/arm64/include/asm/uaccess.h.* —
  <https://github.com/torvalds/linux/blob/master/arch/arm64/include/asm/uaccess.h>
