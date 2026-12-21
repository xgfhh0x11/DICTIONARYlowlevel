# BIOS top-swap / boot block protection not set (chipsec common.bios_ts)

> When the BIOS Interface Lock and Top-Swap bits are left unlocked, ring-0 software can flip the Top-Swap (TS) bit and make the CPU fetch its first instructions from an attacker-controlled boot block, hijacking the earliest stage of boot.

## Mechanism

!!! note "Why it works — Top-Swap redirects the reset vector, and nothing locks it"
    On Intel platforms, **Top-Swap** is a chipset feature that lets the firmware update the **boot block** (the code mapped at the top of the 4 GB address space, containing the reset vector) safely across a power failure. When the Top-Swap (`TS`) bit in the chipset's Backed-Up Control register (`BUC.TS`) is set, the chipset **swaps** the top boot-block region with an alternate (backup) block, so the CPU fetches reset-vector code from the swapped location instead of the normal one.

    This is meant for recovery, but it is a security primitive in disguise: whoever controls `BUC.TS` controls which block the reset vector comes from. The invariant that protects it is **BIOS Interface Lock-Down** — `GCS.BILD` (BIOS Interface Lock-Down) must be set so the Top-Swap configuration becomes read-only until reset, and `BC.TSS` (Top Swap Status) reflects/locks the state. If `BILD` is left clear, ring-0 code can toggle `BUC.TS` at will, point the reset vector at a boot block it has staged in the swap region (often the protected boot block is *not* covered by the SPI write-protect range), and on the next reset the platform boots attacker code **before** Boot Guard / Secure Boot measurements that depend on a trustworthy boot block.

    CHIPSEC's `common.bios_ts` module audits exactly these bits: it "checks for BIOS Interface Lock including Top Swap Mode" by reading `GCS[BILD]`, `BC[TSS]`, and `BUC[TS]`, and reports whether the BIOS interface is locked down. An unlocked configuration is the misconfiguration this atom describes.

## Walkthrough

Run the dedicated CHIPSEC module:

```text
# chipsec_main -m common.bios_ts
```

The module reads three fields and reports the lock state:

```text
[*] BIOS Interface Lock-Down (BILD) : 0       # GCS bit 0
[*] Top Swap Status (TSS)           : 0       # BIOS_CNTL / BC bit
[*] Top Swap (TS)                   : 0       # BUC bit 0
[-] FAILED: BIOS Interface is not locked (including Top Swap Mode)
```

(The exact label text varies by CHIPSEC version; the load-bearing facts are the three bit names and the PASS/FAIL verdict.)

- **PASSED** — `GCS.BILD` is set, so Top-Swap and the BIOS interface are locked until reset; ring-0 cannot flip `BUC.TS`.
- **FAILED** — `BILD` is clear; `BUC.TS` is writable from the OS, so the reset vector can be redirected to a backup boot block.

Conceptual abuse path (defensive understanding only):

```text
1. Stage a malicious boot block in the alternate (swap) region of SPI flash
   (often outside the SMM-protected write range).
2. With BILD clear, set BUC.TS = 1 from ring 0.
3. Trigger a reset. The chipset serves the reset vector from the swapped block.
4. Attacker code runs at the very start of boot, before measured/verified boot
   stages that assume the boot block is authentic.
```

!!! warning "Defensive use only"
    This documents an auditable misconfiguration. The goal is to detect and lock the bits, not to weaponize boot redirection on production systems.

## Detection

- **CHIPSEC:** `chipsec_main -m common.bios_ts` — a FAILED result means BIOS Interface Lock-Down / Top-Swap is not locked.
- Pair it with `common.bios_wp` (`BIOS_CNTL` BLE/SMM_BWP), `common.spi_desc`, and `common.spi_lock` to confirm the swap region is actually write-protected — top-swap abuse usually depends on the backup block being writable.
- Re-audit after every firmware update; OEMs sometimes regress the lock on new BIOS revisions.

## Mitigation

!!! warning "Set BILD so Top-Swap config is read-only until reset"
    - Firmware must **set `GCS.BILD` (BIOS Interface Lock-Down)** late in boot so `BUC.TS` and the Top-Swap configuration become immutable until the next reset.
    - **Write-protect both the primary and the backup boot block** in the SPI flash (protected ranges + `BIOS_CNTL` SMM_BWP/BLE) so a swapped block cannot be staged.
    - Anchor the boot block in **Intel Boot Guard** measured/verified boot so even a swapped block is rejected.
    - Apply OEM BIOS updates that enable these locks if the shipping configuration leaves them clear.

See also: [SPI flash BIOS write-protection misconfig](spi-flash-bios-write-protection-misconfig.md), [S3 boot-script tampering](s3-boot-script-tampering.md), [Boot Guard TOCTOU vulnerability](../mitigation/boot-guard-toctou-vulnerability.md).

## References

- [CHIPSEC — chipsec.modules.common.bios_ts module documentation](https://chipsec.github.io/modules/chipsec.modules.common.bios_ts.html)
- [chipsec/chipsec — common/bios_ts.py source](https://github.com/chipsec/chipsec/blob/main/chipsec/modules/common/bios_ts.py)
- [Bulygin, Bazhaniuk, Furtak, Loucaides — Summary of Attacks Against BIOS and Secure Boot (DEF CON 22)](https://www.c7zero.info/stuff/DEFCON22-BIOSAttacks.pdf)
