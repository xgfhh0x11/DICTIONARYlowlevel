# Firmware-targeting ransomware/implant tooling (TrickBoot / TrickBot)

> A commodity-malware module that probes SPI flash write-protection to enable firmware persistence or destructive "bricking" below the operating system.

## Mechanism

!!! note "The invariant being crossed"
    The security boundary here is the **firmware write-protection lock** on the SPI flash that stores the platform BIOS/UEFI image. By design, that flash region should be writable only from System Management Mode (SMM) or during an authenticated firmware update, and the platform exposes lock bits that, once set early in boot, should make the region immutable until the next reset. If those lock bits are never set, or are set inconsistently, then any code running with kernel/driver privilege can write firmware directly — collapsing the trust boundary between "transient OS-level malware" and "persistent, below-the-OS implant."

TrickBoot is a reconnaissance/enablement module added to the TrickBot crimeware platform. Reported by Eclypsium and Advanced Intelligence in December 2020, it embeds an obfuscated copy of the legitimate **RWEverything `RwDrv.sys`** kernel driver — a signed driver that exposes raw hardware access (PCI config space, MMIO) to user mode. Using that driver as a stepping stone, the module reads the chipset's BIOS write-protection state:

- The **BIOS Control Register** lock-enable (BLE) and write-protect-enable bits (conceptually, whether the flash is locked).
- **SMM-based BIOS write protection** (the EISS/SMM_BWP style protection).
- **Protected Range registers** that define read/write-locked flash ranges.

It first fingerprints the platform by reading PCI Vendor/Device IDs to confirm a supported Intel chipset generation (Skylake through Comet Lake, plus some server PCHs), because register locations differ per generation. The module *as observed* only checks whether protection is enabled; it does not modify firmware in the wild. However, the codebase already contains primitives to **read, write, and erase** firmware, which is what makes it dangerous: a vulnerable, unlocked platform is one step from a persistent implant or a destructive brick.

## Walkthrough

High-level conceptual flow from the public Eclypsium/AdvIntel report:

1. TrickBot is delivered and gains code execution; the `permadll`/TrickBoot module is fetched.
2. The module drops and loads the embedded `RwDrv.sys` as a service to obtain a hardware-access primitive.
3. It reads PCI identifiers to map the host to a known Intel PCH and locate the relevant flash-control registers.
4. It queries the BIOS write-protection lock bits and protected-range registers via that driver.
5. It reports whether the BIOS region is writable. On an unprotected host, the embedded read/write/erase primitives could then be used to install a firmware implant (persistence) or zero the BIOS region (destruction).

!!! warning
    The threat model is "ransomware end-game leverage": an actor who can brick firmware can demand payment to avoid mass, unrecoverable hardware bricking, and an actor who can implant firmware survives OS reinstall and disk replacement.

## Detection

- **Driver telemetry:** loading of `RwDrv.sys` (or any RWEverything-style raw-access driver) on endpoints that have no legitimate need for it; service creation pointing at a dropped driver in the Windows directory.
- **Vulnerable-driver / BYOVD signals:** EDR alerts on known hardware-access drivers being side-loaded by a non-administrative tool chain.
- **IOCTL behavior:** `DeviceIoControl` calls targeting SPI/PCH controller interfaces from unexpected processes.
- **Firmware integrity baselining:** periodic capture and comparison of the SPI flash image against a known-good golden image (e.g., with CHIPSEC) to catch unauthorized modification.
- **Context:** any host with a confirmed TrickBot infection should be treated as a potential firmware-compromise candidate and triaged accordingly.

## Mitigation

- **Set and verify flash write-protection:** ensure the platform locks the BIOS Control Register (BLE), enables SMM-based protection, and configures Protected Range registers so the BIOS region is read/write-locked at runtime (i.e., avoid SPI flash write-protection and flash-descriptor misconfigurations).
- **Apply firmware updates** from the OEM that correct write-protection configuration; several vendors shipped fixes after the disclosure.
- **Block vulnerable drivers:** use Microsoft's vulnerable-driver blocklist / [HVCI](hypervisor-protected-code-integrity.md) and WDAC-style policies to prevent loading of RWEverything-class drivers.
- **Boot-chain hardening:** enable Intel Boot Guard / verified boot so an implanted firmware image fails verification at the next boot (see [Boot Guard TOCTOU vulnerability](boot-guard-toctou-vulnerability.md) for limits of this defense).
- **Incident response:** add firmware integrity verification (CHIPSEC-style) to IR playbooks for TrickBot-affected estates; reflash from a trusted image where compromise is suspected.

See the related criminal-tooling entry [Conti firmware-targeting tooling](conti-firmware-targeting-tooling.md).

## References

- [TrickBot Now Offers "TrickBoot": Persist, Brick, Profit — Eclypsium](https://eclypsium.com/blog/trickbot-now-offers-trickboot-persist-brick-profit/)
- [TrickBot's new 'TrickBoot' module infects your UEFI firmware — BleepingComputer](https://www.bleepingcomputer.com/news/security/trickbots-new-trickboot-module-infects-your-uefi-firmware/)
- [Supermicro, Pulse Secure release fixes for 'TrickBoot' attacks — BleepingComputer](https://www.bleepingcomputer.com/news/security/supermicro-pulse-secure-release-fixes-for-trickboot-attacks/)
