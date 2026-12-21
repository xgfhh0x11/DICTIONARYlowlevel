# Binarly SMM callout in combined DXE/SMM, Fujitsu (BRLY-2021-019)

> A Fujitsu SD-host SMI handler calls EFI_BOOT_SERVICES (LocateProtocol/FreePool) from SMRAM during first-SMI initialization; overwriting those Boot Services pointers gives ring -2 arbitrary code execution.

## Mechanism

!!! note
    System Management Mode runs in **ring -2**, with its code and data sealed inside
    **SMRAM** — unreadable and unwritable by the ring-0 OS once locked. The CPU enters
    SMM only on a System Management Interrupt (SMI), saving state and dispatching to a
    registered handler. The isolation holds only as long as SMM code touches nothing
    outside SMRAM. A **combined DXE/SMM driver** is built to run in both the boot-time
    DXE phase and as an SMI handler, so it naturally references DXE-era globals: the
    `EFI_BOOT_SERVICES` table (`gBS`) and pointers it returns. Those tables live in
    ordinary DRAM, **outside SMRAM**. After `EfiSmmReadyToLock` the OS owns that memory,
    so an attacker can overwrite a function pointer inside the Boot Services table. When
    the SMI handler later calls `gBS->LocateProtocol()` or `gBS->FreePool()` from within
    SMRAM, it jumps through the attacker-controlled pointer — running the payload at SMM
    privilege. This is a classic **SMM callout**: privileged code calling outward to a
    target an unprivileged actor controls.

## Walkthrough

From Binarly advisory BRLY-2021-019 (CVE-2021-41840, CERT/CC VU#796611), affecting
Fujitsu LIFEBOOK E459/E449 (Insyde-based), driver **SdHostDriver**, vulnerable code at
**offset 0xB94**, SMI handler GUID `3779ad93-b988-43bc-91f0-3b6c6e38fadb`.

1. The driver is a combined DXE/SMM module; a global (`gPMTimerBlock`) is initialized
   lazily on the **first** SMI handler invocation.
2. That initialization path performs boot-services lookups — conceptually
   `gBS->LocateProtocol(...)` and a later `gBS->FreePool(...)` — using the in-DRAM
   `EFI_BOOT_SERVICES` table.
3. Because the table sits **outside SMRAM**, a ring-0 attacker overwrites the
   `LocateProtocol()` or `FreePool()` entry with the address of shellcode, then triggers
   the SWSMI handler.
4. The handler calls through the overwritten Boot Services pointer inside SMRAM →
   arbitrary code execution in SMM.

??? example "Conceptual trigger path (illustrative, not weaponized)"
    ```c
    // ring 0, before the SMI:
    //   gBS (EFI_BOOT_SERVICES) lives in DRAM, outside SMRAM:
    //   gBS->LocateProtocol = &payload;   // or gBS->FreePool = &payload
    // then assert the SW SMI so SdHostDriver runs its first-SMI init path
    // -> handler invokes gBS->LocateProtocol() == &payload  in SMRAM (ring -2)
    ```

!!! warning
    CVSS v3.1 7.5 (High), vector `AV:L/AC:H/PR:H/UI:N/S:C/C:H/I:H/A:H`. The DXE-to-SMM
    escalation path requires the attacker to stage the overwrite before the SMI; this is
    a conceptual repro for authorized research, not a turnkey exploit.

## Detection

- **CHIPSEC**: `chipsec_main -m common.smm` and `tools.smm.smm_ptr` to fuzz SMI handlers
  for unsafe pointer use; verify SMRAM lock (D_LCK) and `SMM_Code_Chk_En`.
- **Binarly FwHunt** carries a rule for this advisory ID matching the callout pattern;
  scan firmware images / SPI dumps with it.
- Static review: any combined DXE/SMM driver that dereferences `gBS`/`gRT` from an SMI
  handler after lock is a callout suspect — especially lazy "first-SMI" init paths.

## Mitigation

- Apply the Insyde/Fujitsu BIOS update (Insyde PSIRT fix dated 2021-11-09) that
  remediates CVE-2021-41840.
- Refactor combined DXE/SMM drivers so the SMM half never references `gBS`/`gRT`:
  capture any needed services into SMRAM-resident copies before `EfiSmmReadyToLock`, and
  perform initialization at registration time rather than on first SMI.
- Enforce hardware backstops: `SMM_Code_Chk_En` (block SMM execution outside SMRAM),
  locked SMRAM (SMRR/SMRAMC D_LCK), and an SMM supervisor / deprivileging layer where
  available.

## References

- [BRLY-2021-019 advisory](https://www.binarly.io/advisories/brly-2021-019)
- [NVD: CVE-2021-41840](https://nvd.nist.gov/vuln/detail/CVE-2021-41840)
- [CERT/CC VU#796611](https://www.kb.cert.org/vuls/id/796611)
