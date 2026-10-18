# CTRR (Configurable Text Read-Only Region)

> CTRR is Apple's A12+ hardware-enforced successor to KTRR: the memory controller locks the kernel text/RO region so kernel code can never be modified, even by ring-0 attackers.

## Mechanism

!!! note "Bug class / invariant"
    Once an attacker has kernel read/write, the natural next step is to **patch kernel
    code** (disable checks, install hooks). CTRR enforces the invariant that **the kernel
    text and read-only region cannot be written after lock — by anyone, including the
    kernel itself.** Like its predecessor KTRR (Kernel Text Read-Only Region / "RoRgn"),
    CTRR is enforced in the **memory controller (AMCC)** that all memory accesses pass
    through: a start/end/lock MMIO range is programmed early in boot and locked. After
    lock, any write into the protected physical range is rejected by hardware, regardless
    of page-table permissions. "Configurable" reflects A12+'s more flexible region setup
    versus KTRR. This removes the simple "patch the kernel to win" primitive and forces
    attackers toward data-only or PPL-mediated techniques.

## Walkthrough

High-level, conceptual (from public reverse-engineering writeups):

1. Early in boot, the kernel programs the CTRR/RoRgn start/end registers to cover kernel
   text and constant data, then sets the lock bit.
2. After lock, the memory controller refuses writes into that physical range.
3. An attacker with a kernel R/W primitive attempts to overwrite kernel code or modify a
   page table to remap the protected pages writable.
4. The write to protected physical memory is rejected by the AMCC (and PPL sanitizes page
   tables to prevent remapping the region writable).
5. Code patching fails; the attacker must fall back to data-only manipulation or attack the
   lock window itself (e.g. via a coprocessor, as in later research).

!!! warning
    CTRR protects **code integrity at rest**, not all kernel state. Research (e.g. exploits
    abusing coprocessors / DMA paths and PPL bypasses) has shown the protected-region model
    can sometimes be sidestepped without writing the locked range directly. CTRR is one
    layer of Apple's defense-in-depth.

## Detection

- On managed Apple platforms detection is largely **preventive/hardware**; defenders rely on
  Apple's secure-boot chain and integrity attestation rather than host telemetry.
- Unexpected kernel-integrity failures / panics referencing the protected region can
  indicate tampering attempts.

## Mitigation

- CTRR itself is the mitigation: keep devices on supported A12+ hardware and current iOS/macOS.
- Combine with PPL (Page Protection Layer bypass via debug registers
  documents the related layer), [ARM Pointer Authentication](arm-pointer-authentication.md),
  and signed/verified boot.
- Apply Apple security updates promptly to close lock-window and coprocessor bypasses.

## References

- [KTRR (Siguza)](https://siguza.github.io/KTRR/)
- [KTRW: The journey to build a debuggable iPhone (Project Zero)](https://projectzero.google/2019/10/ktrw-journey-to-build-debuggable-iphone.html)
