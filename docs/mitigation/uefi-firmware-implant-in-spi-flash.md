# UEFI firmware implant in SPI flash (MoonBounce / LoJax)
> SPI-flash-resident UEFI implants that modify a DXE firmware component to hook the boot chain and inject OS-level malware, persisting beneath the operating system.

## Mechanism

!!! note
    SPI flash holds the platform's UEFI/BIOS firmware. An implant written there runs on every boot, before the OS, and survives OS reinstallation and even hard-disk replacement â€” the same persistence property as any firmware rootkit, but here the malicious bytes live in the motherboard's SPI flash chip itself.

    Two public, in-the-wild families illustrate the class:

    - **MoonBounce** (Kaspersky) modifies an *existing* firmware component, `CORE_DXE` (the DXE Foundation), rather than adding a new driver â€” making it stealthier and harder to spot by enumeration. It hooks core EFI Boot Services so that the boot flow is diverted into attacker shellcode appended to the component.
    - **LoJax** (ESET) â€” the first UEFI rootkit reported in the wild, attributed to Sednit/APT28 â€” instead *writes to SPI flash from the OS* by abusing a vulnerable signed driver, adding a malicious DXE module whose only job is to drop userland malware to the Windows partition at startup.

    The shared invariant being broken: firmware is assumed immutable and trusted by everything that loads after it. Whether the implant arrives by modifying a DXE component (MoonBounce) or by reflashing through a vulnerable driver (LoJax), once resident it sits inside the root of trust and re-infects the OS on every boot.

## Walkthrough
High-level, from the public Kaspersky (MoonBounce) and ESET (LoJax) writeups â€” conceptual only.

??? example "MoonBounce â€” modify a DXE component in place"
    1. Attacker-controlled shellcode is appended to the `CORE_DXE` component in SPI flash.
    2. The implant hooks EFI Boot Services functions â€” Kaspersky names `AllocatePool`, `CreateEventEx`, and `ExitBootServices` â€” to divert boot flow into the shellcode.
    3. Further hooks are placed into the Windows loader during boot; a malicious kernel driver is injected into kernel memory.
    4. The kernel driver deploys user-mode malware via `svchost.exe`, which beacons to C2 to fetch the final payload. Kaspersky attributes the campaign to APT41 with medium-to-high confidence (overlap with ScrambleCross/StealthVector tooling).

??? example "LoJax â€” reflash SPI from the OS via a vulnerable driver"
    1. A toolset gathers low-level platform info, then **dumps** the current SPI flash contents (firmware backup).
    2. A patching utility **adds a malicious DXE module** to the image; it either writes directly when protections are disabled, or abuses a known chipset write-protection weakness on older platforms.
    3. All of this is done through `RwDrv.sys`, the signed kernel driver from RWEverything, used to reach firmware regions.
    4. On boot, the rogue DXE module drops the userland agent to the Windows partition and ensures it runs at startup. ESET attributes LoJax to Sednit/APT28.

## Detection
- **SPI-flash dump and compare.** Acquire the SPI flash image (out-of-band or with vendor tooling) and diff DXE components against a known-good baseline â€” for MoonBounce, an altered `CORE_DXE` with appended code; for LoJax, an unexpected extra DXE driver.
- **Boot-services hook checks.** Firmware scanners that inspect for hooks on `AllocatePool`/`CreateEventEx`/`ExitBootServices` or boot-time control-flow diversions.
- **Vulnerable-driver telemetry.** Loading of `RwDrv.sys` / RWEverything (or other firmware-access drivers) on a production host is highly suspicious; alert on it (see `vulnerable-signed-firmware-access-drivers`).
- **Host artifacts.** Kernel driver injection and user-mode payloads spawned from `svchost.exe`/the Windows partition that re-appear after a clean reinstall point to firmware-level persistence.

## Mitigation
- **SPI write protection / BIOS region locks.** Correctly configured flash write protection blocks the LoJax-style OS-to-firmware reflash path (see `spi-flash-bios-write-protection-misconfig`).
- **Intel Boot Guard / verified boot.** Hardware-rooted firmware verification on supported platforms prevents unauthorized firmware from executing â€” ESET specifically cites Boot Guard as a relevant defense; see `intel-boot-guard-bypass-key-leak`.
- **Block vulnerable drivers.** Use Microsoft's vulnerable-driver blocklist / WDAC to deny known firmware-access drivers like `RwDrv.sys`.
- **Firmware updates and remediation.** Keep firmware current; on confirmed infection, reflashing with a clean image or replacing the board may be required, since OS reinstall does not remediate.

## References
- [MoonBounce: the dark side of UEFI firmware â€” Kaspersky Securelist](https://securelist.com/moonbounce-the-dark-side-of-uefi-firmware/105468/)
- [LoJax: First UEFI rootkit found in the wild, courtesy of the Sednit group â€” ESET WeLiveSecurity](https://www.welivesecurity.com/2018/09/27/lojax-first-uefi-rootkit-found-wild-courtesy-sednit-group/)
