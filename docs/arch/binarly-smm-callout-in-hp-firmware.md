# Binarly SMM callout in HP firmware (BRLY-2022-022 / CVE-2022-35408)

> A USB-legacy SMI handler (UsbLegacyControlSmm.efi) calls EFI_BOOT_SERVICES from SMRAM; an attacker who relocates a Boot Services pointer during DXE achieves ring -2 arbitrary code execution, even after EfiSmmReadyToLock.

## Mechanism

!!! note
    SMM is x86's "ring -2": its code and data sit in **SMRAM**, locked off from the
    ring-0 OS, and are reachable only when a System Management Interrupt (SMI) switches
    the CPU into that protected region and the dispatcher routes to a registered
    handler. The whole isolation model depends on SMM code calling only into SMRAM. A
    handler that invokes a service through the `EFI_BOOT_SERVICES` table (`gBS`) — or a
    protocol interface it located — is reaching to a structure that lives in normal DRAM
    **outside SMRAM**. Once `EfiSmmReadyToLock` has fired, that DRAM belongs to the OS,
    so a ring-0 (or DXE-phase) attacker can overwrite a function pointer inside the Boot
    Services table. The next time the SMI handler calls through that pointer, it executes
    attacker code *inside SMRAM* at full SMM privilege. This is the **SMM callout**
    pattern: privileged inside-SMRAM code calling out to a target an unprivileged actor
    controls.

## Walkthrough

From Binarly advisory BRLY-2022-022 (CVE-2022-35408), in module
**UsbLegacyControlSmm.efi**, file GUID `88ea1fcb-3a5d-4acf-a0b3-aacb36d4e90f`,
vulnerable code at **offset 0x13F4**. (Binarly disclosed this class across HP enterprise
devices; the advisory's reproduced binary is Framework/Insyde firmware sharing the
Insyde module.)

1. The USB SMI handler is registered via `EfiSmmUsbDispatch2Protocol` and runs inside
   SMRAM on USB-related SMIs.
2. Within the handler it calls an `EFI_BOOT_SERVICES` function without checking that the
   call target resides in SMRAM.
3. An attacker executing during the **DXE phase** (or ring 0 after lock) overwrites the
   relevant `gBS` table pointer with the address of shellcode in DRAM.
4. Triggering the USB SMI makes the handler call through the overwritten pointer inside
   SMRAM → arbitrary code execution in SMM, **even after `EfiSmmReadyToLock`**.

??? example "Conceptual trigger path (illustrative, not weaponized)"
    ```c
    // staged during DXE / ring 0, before the USB SMI:
    //   gBS (EFI_BOOT_SERVICES, in DRAM, outside SMRAM):
    //       gBS-><bootsvc fn> = &payload;       // payload also in DRAM
    // then generate the USB SMI that reaches UsbLegacyControlSmm's handler
    // -> handler calls gBS-><bootsvc fn> == &payload inside SMRAM (ring -2)
    ```

!!! warning
    Per the advisory: CVSS v3.1 7.5 (High), vector
    `AV:L/AC:H/PR:H/UI:N/S:C/C:H/I:H/A:H`. (Some press coverage of the broader HP
    16-bug batch cites different scores; this page follows the primary advisory.) This
    is a conceptual repro for authorized research, not a complete exploit.

## Detection

- **CHIPSEC**: `chipsec_main -m common.smm`, `common.smm_dma`, and the
  `tools.smm.smm_ptr` SMI fuzzer to surface unsafe pointer dereferences in SMI handlers;
  confirm SMRAM lock and `SMM_Code_Chk_En`.
- **Binarly FwHunt** has a rule keyed to BRLY-2022-022 (Insyde) that matches the
  vulnerable callout in `UsbLegacyControlSmm.efi`; scan SPI flash dumps.
- Static review: flag SMI handlers — especially legacy-USB/dispatch handlers — that call
  through `gBS`/`gRT` or a located-protocol interface after lock.

## Mitigation

- Apply HP/Insyde (and Framework) BIOS updates that remediate CVE-2022-35408.
- Remove the callout: resolve and copy any required services/protocols into
  SMRAM-resident storage before `EfiSmmReadyToLock`; never call outward to DRAM pointers
  from an SMI handler.
- Validate that pointers reachable from CommBuffer/handler input target memory outside
  SMRAM and are bounds-checked (EDK II SMM communication guidance).
- Hardware backstops: `SMM_Code_Chk_En` (deny SMM execution outside SMRAM), locked SMRAM
  (SMRR / D_LCK), and an SMM supervisor / deprivileging layer where supported.

## References

- [BRLY-2022-022 (CVE-2022-35408) advisory](https://www.binarly.io/advisories/brly-2022-022)
- [NVD: CVE-2022-35408](https://nvd.nist.gov/vuln/detail/CVE-2022-35408)
- [Binarly: HP enterprise firmware vulnerabilities](https://www.binarly.io/blog/binarly-finds-six-high-severity-firmware-vulnerabilities-in-hp-enterprise-devices)
- [binarly-io/FwHunt: BRLY-2022-022 rule](https://github.com/binarly-io/FwHunt/blob/main/rules/Vulnerabilities/Insyde/BRLY-2022-022.yml)
