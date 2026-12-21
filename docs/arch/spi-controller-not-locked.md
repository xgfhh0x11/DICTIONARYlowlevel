# SPI controller not locked (chipsec common.spi_lock)

> When `HSFS.FLOCKDN` is not set, the SPI flash controller configuration — including the Protected Range registers — can be reprogrammed at runtime, defeating BIOS write protection.

## Mechanism

!!! note "The invariant"
    The PCH SPI flash controller exposes a set of MMIO registers: the hardware
    sequencing flash status/control (`HSFS`/`HSFC`), the Protected Range
    registers (`PR0`–`PR4`) that mark flash ranges read-only/write-protected, and
    the opcode menu (`OPMENU`). These registers are themselves the *enforcement
    mechanism*. The lockdown bit `HSFS.FLOCKDN` exists to make that enforcement
    immutable: once written to 1, it **locks the SPI controller configuration —
    including PR0–PR4 — until the next platform reset**, and FLOCKDN can only be
    cleared by a reset. The invariant is: *if the configuration that protects the
    flash can itself be rewritten by the running OS, then no flash protection is
    real.* When BIOS leaves FLOCKDN = 0, attacker ring-0 code can simply clear or
    re-aim the Protected Ranges and then write the BIOS region.

## Walkthrough

CHIPSEC's `common.spi_lock` reads the controller lock state.

```text
# chipsec_main -m common.spi_lock
[x][ =======================================================================
[x][ Module: SPI Flash Controller Configuration Locks
[x][ =======================================================================
[*] SPI Flash Controller Lockdown (FLOCKDN) = 1
[+] PASSED: SPI Flash Controller configuration is locked
```

A FAIL is `FLOCKDN = 0`. With the controller unlocked, the Protected Range
registers (which CHIPSEC's `common.bios_wp` inspects) are advisory only — an
attacker rewrites `PR0`–`PR4` and proceeds to flash.

!!! warning
    `FLOCKDN` locks the *controller configuration*; it does not by itself make the
    BIOS region read-only. You still need PR registers and/or BIOS_CNTL
    (`spi-flash-bios-write-protection-misconfig.md`) covering the BIOS region.
    All three must be correct together.

## Detection

- Run CHIPSEC `common.spi_lock`; `FLOCKDN = 0` is a FAIL.
- Tools like `flashrom` succeeding at writing the BIOS region from the OS is a
  strong indicator the controller was never locked.

## Mitigation

- BIOS must set `HSFS.FLOCKDN = 1` near the end of POST, after programming the
  Protected Range registers, so the runtime OS cannot reconfigure the controller.

## References

- [chipsec.modules.common.spi_lock — CHIPSEC documentation](https://chipsec.github.io/modules/chipsec.modules.common.spi_lock.html)
- [Eclypsium — Firmware Security Realizations Part 3: SPI Write Protections](https://eclypsium.com/blog/firmware-security-realizations-part-3-spi-write-protections/)
