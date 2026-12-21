# Insyde Int15ServiceSmm SMM callout (CVE-2021-42060)

> An Int15ServiceSmm SW SMI handler in InsydeH2O calls outward from SMRAM through an attacker-influenceable pointer, letting a ring-0 actor hijack execution flow and escalate from ring 0 to ring -2 (SMM).

## Mechanism

!!! note
    SMM is x86's "ring -2": its code and data live in **SMRAM**, a region locked
    away from the ring-0 OS and entered only when a System Management Interrupt
    (SMI) switches the CPU into that protected mode and the dispatcher routes to a
    registered handler. The isolation invariant is simple: **inside-SMRAM code must
    only call inside-SMRAM targets.** A "callout" breaks that invariant — an SMI
    handler running at full SMM privilege invokes a function through a pointer that
    lives in normal DRAM (e.g. an `EFI_BOOT_SERVICES`/`gBS` entry, a located
    protocol interface, or a real-mode INT 15h legacy service vector) **outside
    SMRAM**. After `EfiSmmReadyToLock`, that DRAM belongs to the OS, so a ring-0 or
    DXE-phase attacker can overwrite the target. The next SMI makes the trusted
    handler call through the poisoned pointer *inside SMRAM*, executing attacker
    code at ring -2. The `Int15ServiceSmm` driver registers a software SMI handler
    that performs exactly this kind of outward call, so control of the call target
    yields SMM code execution.

## Walkthrough

From the Insyde advisory (SA-2022007) and NVD for CVE-2021-42060, the affected
component is the **Int15ServiceSmm** driver in InsydeH2O, attributed to the
Binarly efiXplorer team. The NVD text describes it as "*an Int15ServiceSmm SMM
callout vulnerability [that] allows an attacker to hijack execution flow of code
running in System Management Mode.*"

1. `Int15ServiceSmm` registers a software SMI handler (an INT 15h-style legacy
   service path) that runs inside SMRAM when the corresponding SW SMI is raised.
2. Within the handler, execution flows out through a pointer/service that resides
   in DRAM **outside SMRAM** — the classic callout pattern (see
   [smm-callout.md](smm-callout.md)).
3. An attacker executing at ring 0 (or during the DXE phase) overwrites that
   outward call target with the address of shellcode in DRAM.
4. Triggering the SW SMI makes the handler dispatch through the poisoned target
   *inside SMRAM*, escalating ring 0 → ring -2.

??? example "Conceptual trigger path (illustrative, not weaponized)"
    ```text
    # representative, from public advisory class — NOT a working chain
    # 1. stage payload + overwrite the outward call target (DRAM, outside SMRAM)
    # 2. raise the Int15ServiceSmm software SMI (write the trigger value to the SW SMI port)
    # 3. handler calls through the attacker-controlled target -> code runs in SMM
    ```

!!! warning
    Scores diverge across sources: the Insyde advisory lists CVSS 3.1 7.5
    (`AV:L/AC:H/PR:H/UI:N/S:C/C:H/I:H/A:H`); NVD lists 8.2
    (`AV:L/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H`). The exact SW SMI number and code
    offset are not published in the primary advisory; this page keeps those
    conceptual. This is part of the Insyde "23 vulnerabilities" disclosure
    (see [insydeh2o-smm-memory-corruption-cluster.md](insydeh2o-smm-memory-corruption-cluster.md)).

## Detection

- **CHIPSEC**: run `chipsec_main -m common.smm` and the `tools.smm.smm_ptr` SMI
  fuzzer to surface SMI handlers that dereference unsafe/relocatable pointers;
  confirm SMRAM is locked and `SMM_Code_Chk_En` is set.
- **Binarly FwHunt**: scan SPI flash dumps with the efiXplorer/Binarly rule set
  for the `Int15ServiceSmm` callout pattern.
- Static review: flag SMI handlers (especially legacy INT 15h / dispatch
  handlers) that call through a pointer or service that is not proven to reside in
  SMRAM after lock.

## Mitigation

- Apply InsydeH2O firmware updates: Kernel 5.0 → 05.08.49, 5.1 → 05.16.49,
  5.2 → 05.23.22, 5.3 → 05.32.22 (5.4/5.5 unaffected per SA-2022007). Obtain the
  build from the platform/OEM vendor.
- Remove the callout: copy any required service/protocol into SMRAM-resident
  storage before `EfiSmmReadyToLock`; never dispatch through a DRAM pointer from
  an SMI handler.
- Hardware backstops: `SMM_Code_Chk_En` (deny SMM execution outside SMRAM),
  locked SMRAM (SMRR / D_LCK), and an SMM supervisor / deprivileging layer where
  supported.

## References

- [Insyde Security Advisory SA-2022007 (CVE-2021-42060)](https://www.insyde.com/security-pledge/SA-2022007)
- [NVD: CVE-2021-42060](https://nvd.nist.gov/vuln/detail/CVE-2021-42060)
- [CERT/CC VU#796611: InsydeH2O UEFI software impacted by multiple SMM vulnerabilities](https://kb.cert.org/vuls/id/796611)
