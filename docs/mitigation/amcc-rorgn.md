# AMCC (Apple Memory Cache Controller) RoRgn

> The hardware read-only region enforced by Apple's memory controller (AMCC): a DRAM page range that the controller silently drops all writes to, giving KTRR a second, MMU-independent guarantee that kernel code and read-only data can never be modified.

## Mechanism

!!! note "The invariant"
    Software W^X protections (page-table permission bits) can be undone by anyone who
    can reach the page tables or the system registers that govern translation. KTRR
    closes that gap by enforcing the read-only kernel region at **two** independent
    hardware layers. One layer lives in the CPU's MMU (the `KTRR_LOWER_EL1` /
    `KTRR_UPPER_EL1` / `KTRR_LOCK_EL1` registers force instruction fetches at EL1 to
    fail outside the locked range). The **other layer is the AMCC** — the memory
    controller that sits between the CPU and DRAM. The AMCC is configured with a
    physical *Read-Only Region* (RoRgn): start page, end page, and a lock. Once locked,
    the controller **rejects every write whose physical address falls inside the
    region**, regardless of the page tables, regardless of EL, regardless of which core
    issued it. Because the check is below the MMU, no amount of page-table or
    translation-register manipulation can produce a successful write to kernel text.
    The lock is one-way: after the lock register is written, the base/end/lock fields
    are immutable until the next reset.

The RoRgn covers the contiguous read-only span of the kernelcache, from the
`__PRELINK_TEXT` segment through `__LAST`. The executable subset (what the MMU also
marks `r-x`) runs from `__PRELINK_TEXT` to `__TEXT_EXEC`; `__LAST.__pinst` sits inside
the RoRgn but is made non-executable once the MMU is on. KTRR is set up early in boot
by iBoot/XNU and locked before untrusted code runs.

## Walkthrough

The RoRgn is plain MMIO in the AMCC register block. Per Siguza's KTRR analysis the
three fields live at fixed offsets from the AMCC base:

| Field            | Offset  | Meaning                              |
|------------------|---------|--------------------------------------|
| `rRORGNBASEADDR` | +0x7e4  | start page number of the region      |
| `rRORGNENDADDR`  | +0x7e8  | end page number of the region        |
| `rRORGNLOCK`     | +0x7ec  | write 1 to lock all three fields      |

XNU's lockdown sequence is conceptually:

```c
// illustrative — physical writes to the AMCC MMIO block (amcc_base)
rRORGNBASEADDR = atop(rorgn_begin);   // __PRELINK_TEXT, page number
rRORGNENDADDR  = atop(rorgn_end);     // __LAST, page number
rRORGNLOCK     = 1;                   // one-way lock: fields now frozen
__asm__ volatile("isb sy");

// then the MMU side:
__builtin_arm_wsr64("ARM64_REG_KTRR_LOWER_EL1", rorgn_begin);
__builtin_arm_wsr64("ARM64_REG_KTRR_UPPER_EL1", rorgn_end);
__builtin_arm_wsr64("ARM64_REG_KTRR_LOCK_EL1",  1);
```

After lock, the two layers behave as follows:

- **AMCC layer:** a store to any physical address in `[rRORGNBASEADDR, rRORGNENDADDR]`
  is *accepted and discarded* by the controller — the write silently vanishes, the data
  in DRAM is unchanged. There is no fault.
- **MMU/KTRR layer:** an instruction fetch at EL1 with the MMU enabled that targets an
  address outside the KTRR executable range faults, so injected code elsewhere can't run
  as kernel.

??? example "Verifying the lock with a kernel R/W primitive"
    A common bring-up check (used in jailbreak/RE tooling) is to obtain a physical-write
    primitive, write a sentinel into a known kernel-text page, then read it back:

    ```
    // pseudo: with kernel phys read/write
    pa = kvtophys(addr_in_kernel_text);
    phys_write64(pa, 0x4141414141414141);
    val = phys_read64(pa);
    // val == original instruction, NOT 0x41414141...  -> AMCC dropped the write
    ```

    A successful write would mean the RoRgn lock was not engaged (e.g. an unpatched
    pre-KTRR device or a controller without RoRgn). On KTRR-enforcing devices the write
    is a no-op.

!!! warning "This is not a software toggle"
    On KTRR/CTRR hardware there is no register a compromised EL1 kernel can flip to
    re-enable writes after lock. Bypasses target the *configuration window before
    lock* (e.g. boot-chain compromise) or hardware glitching — not the locked state.

## Detection

- A physical write to kernel text that reads back unchanged (the sentinel test above)
  confirms the AMCC RoRgn is active.
- On A12+ the equivalent in-core memory-controller protection is exposed via the CTRR
  registers; the same "writes are dropped, fetches outside range fault" behavior holds.

## Mitigation

RoRgn *is* the mitigation. It complements rather than replaces the MMU side: the AMCC
defends data-at-rest in DRAM (no writes), and KTRR's MMU registers defend execution (no
fetch of unlocked pages as EL1 code). Because both are one-way locked early in boot,
runtime kernel R/W alone cannot re-open kernel text — see `aprr` and `pac` for the
adjacent per-page / pointer-integrity layers, and `secure-boot-bypass` for attacks that
target the pre-lock boot window.

## References

- [KTRR — Siguza's Blog](https://blog.siguza.net/KTRR/)
- [KTRW: The journey to build a debuggable iPhone — Project Zero](https://googleprojectzero.blogspot.com/2019/10/ktrw-journey-to-build-debuggable-iphone.html)
