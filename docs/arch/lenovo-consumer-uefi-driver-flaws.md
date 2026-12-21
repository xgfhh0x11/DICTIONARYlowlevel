# Lenovo consumer UEFI driver flaws (CVE-2021-3970 / CVE-2021-3971 / CVE-2021-3972)

> ESET found three UEFI firmware bugs across 100+ Lenovo consumer notebooks: an SMM handler (LenovoVariableSmm) with an unvalidated pointer giving SMRAM read/write, plus two manufacturing-only drivers left active in production that disable SPI flash protection and UEFI Secure Boot via NVRAM variables.

## Mechanism

!!! note
    Two distinct trust boundaries break here. (1) **SMM/SMRAM (CVE-2021-3970):** an
    SMI handler in `LenovoVariableSmm` runs at ring -2 inside SMRAM and accepts a
    physical address from its caller without proving that address lies *outside*
    SMRAM. The invariant — *an SMM handler must validate every caller-supplied
    pointer against the SMRAM range before dereferencing it* — is violated, so a
    ring-0 attacker can pass an SMRAM address and obtain arbitrary read/write of
    SMRAM (a confused-deputy ring 0 → ring -2 path). (2) **Manufacturing drivers
    left enabled (CVE-2021-3971/-3972):** firmware drivers meant only for the
    factory were shipped in production images and can be re-activated by creating a
    specially named NVRAM (UEFI) variable. The boundary that breaks is the
    expectation that production firmware contains no developer/debug paths — these
    drivers, once triggered, **directly disable SPI flash write protection** or
    **turn off UEFI Secure Boot**, removing the very mechanisms that would block a
    firmware implant.

## Walkthrough

From ESET's WeLiveSecurity disclosure and the Lenovo advisory (LEN-73440):

- **CVE-2021-3970 — `LenovoVariableSmm`.** NVD: "*a potential vulnerability in
  LenovoVariable SMI Handler due to insufficient validation ... may allow an
  attacker with local access and elevated privileges to execute arbitrary code.*"
  The handler "*accepts unvalidated physical addresses,*" letting an attacker
  "*pass any physical address — including an address from the SMRAM range,*"
  yielding arbitrary read/write from/to SMRAM (CWE-20).
- **CVE-2021-3971 — `SecureBackDoor` / `SecureBackDoorPeim`** (with
  `PchBiosWriteProtect`, `BiosRegionLock`). Creating an NVRAM variable named
  `cE!` in the `LENOVO_BACKDOOR_NAMESPACE_GUID` namespace causes the driver to
  skip proper configuration of the **BIOS Control Register** and **Protected
  Range** registers, disabling SPI flash write protection.
- **CVE-2021-3972 — `ChgBootDxeHook` / `ChgBootSmm`.** Creating the matching
  `ChgBoot*` UEFI variable makes the hook "*set the byte value of the Setup UEFI
  variable at offset 0x4D9 to zero,*" disabling UEFI Secure Boot.

??? example "Conceptual triggers (illustrative, not weaponized)"
    ```text
    # representative, from the public ESET writeup -- NOT weaponized
    # CVE-2021-3970: SMI handler reads a physical address from caller and R/W's it
    #   -> caller supplies an address inside SMRAM -> arbitrary SMRAM read/write
    # CVE-2021-3971: SetVariable("cE!", LENOVO_BACKDOOR_NAMESPACE_GUID, ...) on next
    #   boot path -> driver leaves BIOS Control Register / PRx unlocked
    # CVE-2021-3972: SetVariable("ChgBoot*", ...) -> Setup[0x4D9] = 0 -> Secure Boot off
    ```

!!! warning
    NVD scores CVE-2021-3970 at CVSS 3.1 6.7 (MEDIUM,
    `AV:L/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H`, CWE-20). All three need an
    already-privileged local attacker. Over 100 consumer models (IdeaPad, Legion,
    Yoga, ThinkBook, V-series) are affected; some end-of-support models received no
    fix. (The originally requested CVE-2022-3430 / CVE-2021-3614 IDs are
    approximate; this page documents the ESET WeLiveSecurity trio — CVE-2021-3970/
    -3971/-3972 — as the primary, source-verified material.)

## Detection

- **CHIPSEC**: `chipsec_main -m common.bios_wp` to check SPI flash write
  protection (`BIOSWE`/`BLE`/`SMM_BWP`/PRx); `-m common.secureboot.variables` to
  validate Secure Boot variable state; `-m common.smm` plus `tools.smm.smm_ptr`
  for the SMM handler pointer validation.
- **Binarly FwHunt / ESET tooling**: scan SPI dumps for the `SecureBackDoor`,
  `ChgBootDxeHook`, and `LenovoVariableSmm` modules and the backdoor NVRAM
  variable namespaces.
- Enumerate NVRAM variables for the `cE!` / `ChgBoot*` names and the
  `LENOVO_BACKDOOR_NAMESPACE_GUID` namespace.

## Mitigation

- Apply the Lenovo BIOS updates per LEN-73440 for the affected model; replace
  end-of-support devices that will not receive fixes.
- Firmware vendors: strip manufacturing/debug drivers from production images;
  validate every SMI-handler pointer against the SMRAM range before use.
- Defense in depth for unpatchable units: TPM-aware full-disk encryption that
  seals to Secure Boot / firmware-configuration measurements, so a tamper makes
  data inaccessible. Hardware backstops: locked SMRAM (SMRR / D_LCK),
  `SMM_Code_Chk_En`, and SMM-set SPI flash write protection.

## References

- [ESET WeLiveSecurity: When "secure" isn't secure at all — UEFI vulnerabilities in Lenovo consumer laptops](https://www.welivesecurity.com/2022/04/19/when-secure-isnt-secure-uefi-vulnerabilities-lenovo-consumer-laptops/)
- [NVD: CVE-2021-3970](https://nvd.nist.gov/vuln/detail/CVE-2021-3970)
