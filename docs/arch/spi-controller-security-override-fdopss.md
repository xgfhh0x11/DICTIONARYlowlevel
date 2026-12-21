# SPI controller security override / FDOPSS (chipsec common.spi_fdopss)

> When the Flash Descriptor Security Override pin-strap is asserted (`HSFS.FDOPSS = 0`), the SPI flash descriptor's region access permissions are ignored and software gains unrestricted flash access.

## Mechanism

!!! note "The invariant"
    The SPI flash descriptor partitions the chip into regions (Descriptor, BIOS,
    ME, GbE, …) and assigns per-master read/write permissions. On production
    hardware those permissions are *enforced* by the controller. Intel chipsets
    provide a **Flash Descriptor Security Override** pin-strap, surfaced as the
    read-only status bit `HSFS.FDOPSS` (Flash Descriptor Override Pin-Strap
    Status), used during manufacturing/debug. When the override is **active**,
    the controller **ignores the descriptor's access-control settings** and lets
    software read/write any region. The invariant a defender relies on is:
    *FDOPSS reads back as 1 (override NOT active) on a shipped system*. If a board
    ships with the strap jumpered (or otherwise asserted) so that `FDOPSS = 0`,
    descriptor-based protection is silently void — an attacker (often with brief
    physical access to a jumper) gets full flash access regardless of FLOCKDN/PR.

## Walkthrough

CHIPSEC's `common.spi_fdopss` reads the pin-strap status bit.

```text
# chipsec_main -m common.spi_fdopss
[x][ =======================================================================
[x][ Module: SPI Flash Descriptor Security Override Pin-Strap
[x][ =======================================================================
[*] HSFS.FDOPSS = 1
[+] PASSED: SPI Flash Descriptor Security Override is disabled
```

`FDOPSS = 0` is a FAIL: the descriptor's region permissions are being overridden,
so the BIOS/ME regions are wide open even if other locks look correct.

!!! warning
    On many platforms this override is wired to a physical motherboard jumper.
    A `FDOPSS = 0` result therefore can indicate a manufacturing/debug strap left
    in place, which is a physical-access-adjacent exposure.

## Detection

- Run CHIPSEC `common.spi_fdopss`; `FDOPSS = 0` is a FAIL.
- Cross-check by reading flash region permissions from the descriptor and
  confirming the controller actually enforces them.

## Mitigation

- Ship production boards with the descriptor-override strap de-asserted so
  `FDOPSS` reads 1; treat any debug jumper as a physical-security control.

## References

- [chipsec.modules.common.spi_fdopss module — CHIPSEC documentation](https://chipsec.github.io/modules/chipsec.modules.common.spi_fdopss.html)
- [chipsec.modules.common.spi_desc module — CHIPSEC documentation](https://chipsec.github.io/modules/chipsec.modules.common.spi_desc.html)
