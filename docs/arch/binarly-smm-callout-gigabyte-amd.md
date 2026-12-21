# Binarly SMM callout, Gigabyte AMD (BRLY-2022-044 / CVE-2023-20558)

> An SMI handler in a Gigabyte AMD UEFI SMM driver calls out to a function pointer that lives *outside* SMRAM, letting ring-0 code redirect SMM execution and escalate from ring 0 to ring -2.

## Mechanism

!!! note "Why it works — SMM dereferences a pointer the OS can overwrite"
    System Management Mode (SMM) is the x86 "ring -2": its code and data sit in **SMRAM**, locked away from the OS and even the hypervisor. An SMI handler runs there with full physical-memory access. The defensive invariant is that SMM code must depend **only** on data and code *inside* SMRAM, because everything outside it is writable by a ring-0 attacker.

    A **SMM callout** breaks that invariant. The handler, while executing inside SMRAM, reads a pointer (a function pointer, a UEFI protocol interface, or `gBS`/`gRT` boot/runtime-services pointers cached at DXE time) that resides in **OS-owned memory outside SMRAM**, then *calls through it*. Because the pointer's storage is reachable from ring 0, the attacker overwrites it with the address of their own payload before triggering the SMI. The handler then transfers control to attacker code **while still in SMM** — arbitrary code execution at ring -2.

    Binarly's [BRLY-2022-044] (assigned **CVE-2023-20558** by AMD PSIRT, CVSS 7.5, High) is exactly this class on AMD-based Gigabyte devices: an SMM driver hijackable through a callout, "allowing a potential attacker to hijack execution flow of code running in System Management Mode." The payoff is severe: SMM code can bypass SMM-based SPI-flash write protections, install a persistent firmware implant that survives OS reinstalls, and disable Secure Boot / Boot Guard and hypervisor memory isolation.

## Walkthrough

The pattern below is the *illustrative* shape of a callout (from public SMM-callout research) — not a weaponized handler for this specific driver.

A vulnerable handler calls through a pointer in non-SMRAM memory:

```c
// gBS was cached during DXE; its storage is OUTSIDE SMRAM (OS-writable)
extern EFI_BOOT_SERVICES *gBS;

EFI_STATUS EFIAPI SmiHandler (...) {
  // ...inside SMRAM, but gBS->LocateProtocol lives outside SMRAM...
  gBS->LocateProtocol (&SomeGuid, NULL, &Interface);  // CALLOUT
  ((SOME_PROTO *)Interface)->Method (Interface);       // calls attacker-controlled fn ptr
}
```

Conceptual exploitation path (requires only ring-0 / local admin):

```text
1. Map the physical page holding the out-of-SMRAM pointer (gBS, or the protocol interface).
2. Overwrite the target function pointer with the address of a payload buffer in low RAM.
3. Trigger the SMI that reaches the vulnerable handler (e.g. write to APMC port 0xB2).
4. The handler, executing in SMRAM, calls through the poisoned pointer -> payload runs at ring -2.
```

Expected outcome: code executes in SMM context with unrestricted physical access. From there an attacker can clear `BIOS_CNTL` protections and reflash SPI, defeating defenses that the OS cannot.

!!! warning "Defensive use only"
    This entry documents an already-disclosed, vendor-patched issue for detection and remediation. Do not build a concrete exploit against unpatched production firmware.

## Detection

- **CHIPSEC.** Run the SMM modules: `chipsec_main -m common.smm` (SMRAM lock/D_LCK), `-m common.smrr` (SMRR), and `-m common.smm_dma` (TSEG/SMRAM DMA protection). Use `tools.smm.smm_ptr` to fuzz SMI pointer inputs and surface handlers that fault.
- **Firmware diffing / static analysis.** Disassemble SMM drivers (IDA + efiXplorer / Binarly's tooling) and flag any handler that calls through `gBS`, `gRT`, or a protocol interface pointer whose storage is outside SMRAM.
- **Version check.** Compare the installed BIOS version against Gigabyte's fixed releases for the affected models; absence of the fix is the strongest signal.

## Mitigation

!!! warning "Keep all callable pointers inside SMRAM"
    - **Apply the Gigabyte/AMD firmware update** for CVE-2023-20558 (and the sibling BRLY-2022-045). Vendor patching is the only complete fix for a ROM-level bug.
    - SMM drivers must not call out: cache any needed services/interfaces **inside SMRAM** at SMM-ready time, and never dereference a DXE-era `gBS`/`gRT` pointer from an SMI handler.
    - Ensure platform locks are set so a successful callout cannot escalate to a permanent implant: SMRAM `D_LCK`, SMRR, `BIOS_CNTL` BLE/SMM_BWP, and SPI flash protected ranges (see [SPI flash BIOS write-protection misconfig](spi-flash-bios-write-protection-misconfig.md)).

See also: [SMM callout](smm-callout.md), [Binarly SMM callout class](binarly-smm-callout-class.md), [SMRAM not locked](smram-not-locked.md).

## References

- [Binarly — BRLY-2022-044: SMM callout vulnerability in SMM driver on AMD-based Gigabyte devices](https://binarly.io/advisories/BRLY-2022-044/index.html)
- [CERT/CC VU#746790 — SMM callout vulnerabilities identified in Gigabyte UEFI firmware modules](https://kb.cert.org/vuls/id/746790)
- [AMD Security Bulletin AMD-SB-3002 — AMD Server Vulnerabilities, Nov 2023](https://www.amd.com/en/resources/product-security/bulletin/amd-sb-3002.html)
