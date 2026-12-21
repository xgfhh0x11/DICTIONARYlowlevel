# SMRR misconfiguration (SMM Range Register not locked)

> When the BIOS fails to enable/configure the SMM Range Registers, ring-0 software can make SMRAM cacheable and stage a cache-poisoning attack against System Management Mode.

## Mechanism

!!! note "The invariant"
    SMRAM holds the SMI handler code that runs at ring -2. The chipset prevents
    non-SMM code from *reading or writing* the DRAM-backed SMRAM range, but the
    CPU caches are a separate question: a cache line tagged with an SMRAM physical
    address can be filled by ring-0 code if SMRAM is left **cacheable** (WB). The
    **SMM Range Registers (SMRR)** are the architectural fix. `IA32_SMRR_PHYSBASE`
    and `IA32_SMRR_PHYSMASK` define a range that the CPU forces to be
    **non-cacheable and inaccessible** whenever it is *not* executing in SMM.
    The hardware invariant is: *outside SMM, any access — including a cache fill —
    that targets the SMRR range is blocked / aborts.* If the BIOS never programs
    `PHYSMASK.VALID = 1` (or programs a base/mask that does not actually cover
    SMBASE), that invariant is lost and the classic Wojtczuk–Rutkowska CPU cache
    poisoning attack against SMRAM becomes possible.

## Walkthrough

CHIPSEC's `common.smrr` module reads the SMRR MSRs and validates them. It checks
`IA32_SMRR_PHYSBASE.PHYSBASE`, `IA32_SMRR_PHYSBASE.TYPE`,
`IA32_SMRR_PHYSMASK.PHYSMASK`, and `IA32_SMRR_PHYSMASK.VALID`.

```text
# chipsec_main -m common.smrr
[x][ =======================================================================
[x][ Module: CPU SMM Cache Poisoning / System Management Range Registers
[x][ =======================================================================
[*] SMRR range protection is supported
[*] IA32_SMRR_PHYSBASE = 0x000000007B000006 < SMRR PHYSBASE = 0x7B000000  TYPE = 6
[*] IA32_SMRR_PHYSMASK = 0x00000000FF800800 < SMRR PHYSMASK = 0xFF800000  VALID = 1
[+] PASSED: SMRR protection against cache attack is properly configured
```

A FAIL looks like `VALID = 0`, or a base/mask that does not enclose the TSEG/SMBASE
region. The module can also be run with `-a modify` to attempt a memory
modification at the SMRR base as a live confirmation.

!!! warning
    A correctly locked SMRR is necessary but not sufficient. SMRAM must *also* be
    locked (`D_LCK`, see `smram-not-locked.md`) and protected from DMA
    (`smm_dma`, see `toctou-smm-via-dma.md`). SMRR specifically closes the
    cache-poisoning vector described in `smram-cache-poisoning.md`.

## Detection

- Run CHIPSEC `common.smrr` from a privileged OS context during platform
  assessment; FAIL means the cache-poisoning vector is open.
- Compare `IA32_SMRR_PHYSBASE/PHYSMASK` against the TSEG range reported by the
  memory controller; a mismatch indicates the registers do not protect SMBASE.

## Mitigation

- BIOS must program `IA32_SMRR_PHYSBASE/PHYSMASK` to cover the full SMRAM/TSEG
  range with `VALID = 1` and memory type set to the non-cacheable/protected
  behavior, on **every** logical processor, before locking SMRAM.
- Combine with `D_LCK`, SMM_BWP and TSEG-based DMA protection so no single
  misconfiguration re-opens SMRAM.

## References

- [chipsec.modules.common.smrr — CHIPSEC documentation](https://chipsec.github.io/modules/chipsec.modules.common.smrr.html)
- [CHIPSEC Modules / Vulnerabilities](https://chipsec.github.io/development/Vulnerabilities-and-CHIPSEC-Modules.html)
