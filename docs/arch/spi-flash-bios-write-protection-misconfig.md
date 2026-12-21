# SPI flash BIOS write-protection misconfig (BIOS_CNTL BLE / SMM_BWP)

> When BIOS_CNTL is left with BLE clear, SMM_BWP/EISS unset, or PR registers not covering the BIOS region, ring-0 software can write the BIOS region of SPI flash and implant firmware.

## Mechanism

!!! note "The invariant"
    Writes to the BIOS region of SPI flash are gated by the **BIOS Control
    Register (BIOS_CNTL / BC)**:

    - **BIOSWE** (BIOS Write Enable) — when 1, the BIOS region is writable.
    - **BLE** (BIOS Lock Enable) — when 1, any attempt to set BIOSWE generates an
      SMI; the SMI handler is supposed to immediately clear BIOSWE again. BLE is
      sticky until platform reset.
    - **SMM_BWP / EISS** (SMM BIOS Write Protect / Enable In-SMM.STS) — when 1,
      the BIOS region is writable **only** while a logical processor is actually
      in SMM, regardless of BIOSWE.
    - **PR0–PR4** (Protected Range registers) — define flash ranges that are
      read-only even to SMM.

    The intended invariant is: *outside SMM, the BIOS region is never writable.*
    BLE alone is insufficient (the Speed Racer race, see
    `speed-racer-intel-flash-protection-race-condition.md`, beats BLE-only) —
    **SMM_BWP must also be set**. If BLE is clear, or SMM_BWP is unset, or the PR
    registers don't enclose the BIOS region, ring-0 malware can set BIOSWE and
    reflash, installing a persistent implant (`uefi-firmware-implant-in-spi-flash.md`).

## Walkthrough

CHIPSEC's `common.bios_wp` checks BLE, SMM_BWP and PR coverage.

```text
# chipsec_main -m common.bios_wp
[x][ =======================================================================
[x][ Module: BIOS Region Write Protection
[x][ =======================================================================
[*] BC = 0x... << BIOS Control (b:d.f 00:31.5 + 0xDC)
    [00] BIOSWE           = 0
    [01] BLE              = 1
    [05] SMM_BWP          = 1
[+] PASSED: BIOS region write protection is enabled (writes restricted to SMM)
```

A FAIL is `BLE = 0`, or `BLE = 1` with `SMM_BWP = 0` (race-vulnerable), or PR
registers that don't span the BIOS region. To live-test, set BIOSWE from the OS
and observe whether the BIOS region becomes writable.

!!! warning
    `BLE = 1, SMM_BWP = 0` is the classic dangerous state: it *looks* protected
    but is defeated by the Speed Racer TOCTOU race. Always require SMM_BWP.

## Detection

- CHIPSEC `common.bios_wp` FAIL conditions above.
- A successful `flashrom -w` of the BIOS region from the OS proves protection is
  missing or bypassable.

## Mitigation

- Set `BLE = 1` **and** `SMM_BWP/EISS = 1`, clear BIOSWE, and program PR0–PR4 to
  cover the BIOS region, then lock the SPI controller (`FLOCKDN`).
- The SMI handler that services BIOSWE writes must re-clear BIOSWE.

## References

- [chipsec.modules.common.bios_wp module — CHIPSEC documentation](https://chipsec.github.io/modules/chipsec.modules.common.bios_wp.html)
- [Eclypsium — Firmware Security Realizations Part 3: SPI Write Protections](https://eclypsium.com/blog/firmware-security-realizations-part-3-spi-write-protections/)
