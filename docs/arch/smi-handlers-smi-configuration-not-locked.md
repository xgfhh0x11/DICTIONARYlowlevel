# SMI handlers / SMI configuration not locked (chipsec common.smi_lock)

> If the chipset's SMI-enable configuration is left unlocked, ring-0 software can
> clear the Global SMI Enable to disable all SMIs — neutralizing SMM-based
> protections such as BIOS write protection enforced by `SMM_BWP`.

## Mechanism

!!! note "SMM can only defend what an unlocked SMI config can't switch off"
    Many platform protections rely on SMIs firing into trusted SMM handlers —
    most importantly the BIOS write-protection scheme where a write to the flash
    enable bit triggers an SMI (`BLE`) and SMM enforces policy (`SMM_BWP`/`EISS`).
    The chipset exposes:

    - **`GBL_SMI_EN`** in `SMI_EN` — the global enable for chipset SMI sources.
    - **`SMI_LOCK`** (e.g. bit 4 of `GEN_PMCON_1`/General PM Config) — once set,
      `GBL_SMI_EN` (and TCO SMI config) can no longer be changed.

    If firmware never sets `SMI_LOCK`, ring-0 code can clear
    `SMI_EN[GBL_SMI_EN]`, disabling **all** chipset SMIs. The SMI-driven BIOS
    write-protection enforcement then never runs, so flash writes proceed
    unguarded. The broken invariant: *"the OS cannot turn off the SMIs that
    enforce SMM protections."* CHIPSEC's `common.bios_smi` (a.k.a. SMI lock)
    verifies TCO SMI, Global SMI Enable, and the SMI lock state.

## Walkthrough

```bash
# Check that SMI events config (Global SMI Enable / SMI Lock / TCO) is locked.
sudo python chipsec_main.py -m common.bios_smi
```

Interpretation:

```text
[+] SMI events global configuration is locked (SMI Lock)   -> PASS
[-] SMI Lock is not set                                    -> FAIL
```

A FAIL means ring-0 software can clear `GBL_SMI_EN`. Combined with an unlocked
`BIOS_CNTL` (BLE not enforced), this lets an attacker flip `BIOSWE` and write the
SPI flash without an SMI ever firing — see
[SPI flash BIOS write-protection misconfig](spi-flash-bios-write-protection-misconfig.md).

## Detection

- CHIPSEC `common.bios_smi` reporting SMI Lock not set.
- Firmware attestation that includes chipset lock state.

## Mitigation

- Firmware must set `SMI_LOCK` (and lock TCO SMI) early in boot; apply vendor
  updates that do so.
- Pair with `BLE`/`SMM_BWP` enforcement and SPI flash lockdown so the protections
  cannot be bypassed even if one control is weak.

## References

- [chipsec common.bios_smi module documentation](https://chipsec.github.io/modules/chipsec.modules.common.bios_smi.html)
- [chipsec/chipsec common/bios_smi.py source](https://github.com/chipsec/chipsec/blob/main/chipsec/modules/common/bios_smi.py)
