# Binarly SMM callout class (BRLY-2021-046 / CVE-2022-31640, BRLY-2021-047 / CVE-2022-31641)

> An HP EliteBook SMI handler validates attacker-controlled CommBuffer input, then calls EFI_PCD_PROTOCOL->SetBool() located outside SMRAM; overwriting that pointer (or gBS->LocateProtocol) yields arbitrary code execution in ring -2.

## Mechanism

!!! note
    System Management Mode (SMM) is the most privileged x86 execution context
    ("ring -2"). Its code and data live in **SMRAM**, a region locked away from the OS
    so that even ring-0 kernel code cannot read or modify it. Entry is only via a
    System Management Interrupt (SMI); the CPU saves state, switches to SMRAM, and the
    SMM dispatcher routes the SMI to a registered handler. The isolation guarantee
    rests on one rule: **SMM code must only trust data and call targets that live
    inside locked SMRAM.** An *SMM callout* breaks that rule. Many handlers were
    written as combined DXE/SMM drivers and reuse boot-time pointers — the global
    `gBS` (EFI Boot Services table) or a protocol interface obtained via
    `gBS->LocateProtocol()` — which reside in ordinary DXE/runtime memory *outside*
    SMRAM. After `EfiSmmReadyToLock`, those structures are no longer trustworthy: a
    ring-0 attacker can overwrite a function pointer in the Boot Services table or in
    the located protocol's interface, then fire the SMI. The handler dutifully calls
    through the now-attacker-controlled pointer **while executing in SMRAM**, so the
    attacker's payload runs with full SMM privilege.

## Walkthrough

From Binarly advisories BRLY-2021-046 (CVE-2022-31640) and BRLY-2021-047
(CVE-2022-31641), affecting HP devices (e.g., HP EliteBook x360 1040 G8). BRLY-2021-047
is the *same* SMM callout defect found in a *different* module — hence treating the two
as one "class." Representative handler logic from the advisory (offset 0x19C4; handler
GUID `b62bcc9c-6bcb-4707-b365-b8cd40cf0652`):

1. The SWSMI handler receives the OS-supplied **CommBuffer** and checks a selector,
   e.g. `*(CommBuffer + 16) == 0x01` with a non-null pointer at `CommBuffer`.
2. On that path it resolves the PCD protocol — conceptually
   `gBS->LocateProtocol(&gEfiPcdProtocolGuid, NULL, &PcdProtocol)` — and then calls
   `PcdProtocol->SetBool(...)`.
3. Both the `gBS->LocateProtocol` pointer and the located `gEfiPcdProtocol->SetBool`
   pointer live **outside SMRAM**, so a ring-0 attacker overwrites one with the address
   of shellcode, then triggers the SMI.
4. The handler calls through the overwritten pointer inside SMRAM → arbitrary code
   execution in SMM.

??? example "Conceptual trigger path (illustrative, not weaponized)"
    ```c
    // ring 0, before issuing the SMI:
    //  1. locate the in-DRAM EFI_PCD_PROTOCOL interface (outside SMRAM)
    //  2. overwrite its SetBool field with &payload   (payload also in DRAM)
    //  3. prepare CommBuffer so the handler takes the SetBool() branch
    //         CommBuffer[16] = 0x01;  *(void**)CommBuffer = non_null;
    //  4. write the SW SMI command port to invoke the handler
    // -> handler runs PcdProtocol->SetBool == &payload  in SMRAM (ring -2)
    ```

!!! warning
    CWE-20 (improper input validation) is the root cause: the handler trusts pointers
    that an attacker can relocate post-lock. This is a conceptual repro for authorized
    research only — it is not a complete weaponized chain.

## Detection

- **CHIPSEC**: `chipsec_main -m common.smm` and `common.smm_dma`; the
  `tools.smm.smm_ptr` fuzzer exercises SMI handlers for CommBuffer pointer-handling
  flaws. Confirm SMRAM is locked with `chipsec_main -m common.smm` (SMRAMC D_LCK /
  SMM_BWP checks).
- **Binarly FwHunt** ships YARA-style rules keyed to these advisory IDs that match the
  vulnerable callout pattern in firmware images.
- Static review: flag any SMI handler that dereferences `gBS`, `gRT`, or a
  `LocateProtocol`-derived interface after `EfiSmmReadyToLock`.

## Mitigation

- Apply HP BIOS updates that remediate CVE-2022-31640 and CVE-2022-31641.
- Eliminate callouts: SMI handlers must resolve all needed services/protocols *before*
  lock and copy them into SMRAM, and must never call through pointers in non-SMRAM
  memory at runtime.
- Validate that every pointer in CommBuffer (and any pointer it reaches) targets memory
  outside SMRAM for inputs and is bounds-checked, per the EDK II SMM communication
  guidance.
- Enable hardware backstops: `SMM_Code_Chk_En` (Intel SMM code-execution restriction so
  SMM cannot execute outside SMRAM) and, where available, an SMM supervisor / SMI
  deprivileging layer.

## References

- [BRLY-2021-046 (CVE-2022-31640) advisory](https://www.binarly.io/advisories/brly-2021-046)
- [NVD: CVE-2022-31640](https://nvd.nist.gov/vuln/detail/CVE-2022-31640)
- [NVD: CVE-2022-31641](https://nvd.nist.gov/vuln/detail/CVE-2022-31641)
- [Binarly advisories dashboard](https://www.binarly.io/advisories)
