# Speed Racer: Intel flash protection race condition (CVE-2014-8273 / VU#766164)

> A TOCTOU race in the BIOSWE/BLE flash-locking mechanism: by setting BIOSWE on one thread while writing flash on another, an attacker slips writes through before the SMI handler clears BIOSWE.

## Mechanism

!!! note "The invariant"
    BIOS_CNTL is supposed to enforce: *the BIOS region is only writable from SMM*.
    With **BLE = 1** but **SMM_BWP = 0**, the chipset implements this indirectly:
    setting `BIOSWE = 1` is allowed to take effect *immediately*, and only
    **afterward** does setting BIOSWE generate an SMI whose handler clears BIOSWE
    back to 0. As VU#766164 puts it, "a race condition exists that can allow
    writes to the BIOS to occur between the moment that an attempt is made to set
    `BIOS_CNTL.BIOSWE` to 1 and the moment that it is set back to 0 by the SMI."
    The flaw is a classic time-of-check/time-of-use gap: BIOSWE changes value
    *before* BLE-triggered enforcement runs. The invariant ("never writable
    outside SMM") is violated for a small window on every SMI, and that window is
    attacker-repeatable.

## Walkthrough

Conceptual reproduction from the Kallenberg–Wojtczuk disclosure (public,
patched):

1. Two threads pinned to two logical CPUs.
2. **Thread A** spins setting `BIOSWE = 1` in BIOS_CNTL as fast as possible.
3. **Thread B** issues SPI flash writes to the BIOS region in a tight loop.
4. The BLE-triggered SMI fires and clears BIOSWE, but there is a window after
   A sets BIOSWE and before the SMI handler clears it where B's write lands.
5. Most writes are blocked; statistically some get through. Repeat until the
   entire target range is written.

```text
# Conceptual (do not run on production firmware):
thread_A: while(1) outl(BIOS_CNTL_addr, BC | BIOSWE);   // keep re-enabling
thread_B: while(bytes_left) spi_write(flash_off, buf);  // race the SMI
```

The result is "arbitrary changes to any portion of the BIOS firmware not
protected by Protected Range masks." The same primitive was later used in the
wild by the LoJax UEFI implant tooling lineage.

!!! warning
    Educational/defensive only — base any analysis on the public CCC 2014
    whitepaper and CERT note. The point is the *class*: BLE-without-SMM_BWP is
    structurally race-vulnerable.

## Detection

- CHIPSEC `common.bios_wp` flags `BLE = 1, SMM_BWP = 0` as the vulnerable state
  (see `spi-flash-bios-write-protection-misconfig.md`).
- Repeated unexpected SMIs correlated with BIOS_CNTL writes can indicate an
  active race attempt.

## Mitigation

- Set **SMM_BWP/EISS = 1**: the chipset then honors BIOS-region writes *only*
  while a CPU is physically in SMM, eliminating the window — this is exactly the
  fix Intel/CERT recommend.
- Add PR0–PR4 Protected Ranges and lock the controller (`FLOCKDN`).

## References

- [VU#766164 — Intel BIOS locking mechanism race condition (CERT/CC)](https://www.kb.cert.org/vuls/id/766164/)
- [Speed Racer: Exploiting an Intel Flash Protection Race Condition (Kallenberg & Wojtczuk, CCC 2014)](https://fahrplan.events.ccc.de/congress/2014/Fahrplan/system/attachments/2565/original/speed_racer_whitepaper.pdf)
- [Eclypsium — Firmware Security Realizations Part 3: SPI Write Protections](https://eclypsium.com/blog/firmware-security-realizations-part-3-spi-write-protections/)
