# UEFI firmware implant (CosmicStrand)
> A firmware-resident UEFI rootkit that hooks the boot-services and Windows loader chain to inject a kernel payload, surviving OS reinstalls and disk replacement.

## Mechanism

!!! note
    CosmicStrand is a UEFI firmware rootkit found by Kaspersky in modified firmware images on Gigabyte and ASUS motherboards built on the H81 chipset. The defining property of a firmware implant is **persistence below the operating system**: because the malicious code lives in the firmware (not on the disk), it executes on every boot before the OS, and reinstalling Windows or replacing the hard drive does not remove it.

    The implant works by **hijacking the trusted boot chain through a sequence of in-memory hooks**. Each UEFI/boot stage hands control to the next; CosmicStrand inserts itself at each hand-off so that by the time the Windows kernel is running, attacker code has been woven into `ntoskrnl.exe`. The security boundary that is crossed is the assumption that early-boot firmware is trustworthy: the implant lives *inside* the root of trust, so OS-level defenses that load later never see a clean baseline.

## Walkthrough
High-level, from Kaspersky's public Securelist analysis (conceptual, not a recipe). Each step locates the next stage and re-points execution:

1. **Firmware patch.** The malware modifies the `CSMCORE` DXE driver, changing its entry point to redirect execution into attacker code carried in the module's `.reloc` section. Kaspersky notes the firmware was modified by an automated patcher, implying prior access.
2. **Boot-services hook.** It hooks the `HandleProtocol` boot service to recognize specific callers and stage the next patch.
3. **Boot-manager hook.** It patches a transfer routine in the Windows Boot Manager (`Archpx64TransferTo64BitApplicationAsm`).
4. **OS-loader hook.** It locates `OslArchTransferToKernel` in the Windows OS loader (by byte-pattern matching) and hooks it.
5. **Kernel injection.** Code is injected into slack space of the `ZwCreateSection` path inside `ntoskrnl.exe`'s `.text` section, and `PatchGuard` is neutralized by modifying `KiFilterFiberContext` to return without running.
6. **Payload retrieval.** A thread-notify routine fires in the context of `winlogon.exe`, contacting C2 (reported domains include `update.bokts[.]com`) to fetch the actual payload at runtime.

Kaspersky attributed the activity to a Chinese-speaking actor, noting code overlap with the MyKings botnet, with victims observed in China, Vietnam, Iran, and Russia.

## Detection
- **Firmware integrity / SPI-flash scanning.** Dump and analyze the SPI flash image and compare DXE modules (notably `CSMCORE`) against a known-good vendor baseline; a modified entry point or appended `.reloc` code is the core artifact.
- **Boot-chain integrity.** Verify Windows Boot Manager and OS-loader transfer routines and `ntoskrnl.exe` against expected hashes; unexpected hooks on `OslArchTransferToKernel` or patched PatchGuard internals (`KiFilterFiberContext`) are strong signals.
- **Behavioral telemetry.** A thread-notify routine executing in `winlogon.exe` that beacons to external domains, or kernel code resident in `.text` slack space, are EDR/host anomalies worth alerting on.
- **Network indicators.** Outbound connections to known CosmicStrand C2 infrastructure from early-session processes.

## Mitigation
- **Verified/Measured boot.** Intel Boot Guard (and a correctly configured measured-boot/TPM chain) helps ensure only authorized firmware executes; CosmicStrand's persistence depends on an unprotected firmware write path. See `intel-boot-guard-bypass-key-leak` and `secure-boot-bypass` for how these protections themselves can be undermined.
- **SPI write protection.** Ensure BIOS region write protections are correctly configured so the firmware cannot be re-patched from the OS (see `spi-flash-bios-write-protection-misconfig`).
- **Firmware updates from the vendor.** Apply OEM firmware updates and, on suspected infection, reflash with a known-good image â€” OS reinstall alone is ineffective.
- **PatchGuard / kernel integrity.** Kernel-mode code integrity (HVCI) raises the bar for injecting and hiding kernel payloads even after early-boot compromise.

## References
- [CosmicStrand: the discovery of a sophisticated UEFI firmware rootkit â€” Kaspersky Securelist](https://securelist.com/cosmicstrand-uefi-firmware-rootkit/106973/)
