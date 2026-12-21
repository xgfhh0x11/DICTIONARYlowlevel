# Early-boot DMA attack on UEFI (pre-IOMMU window)

> A DMA-capable peripheral attacks RAM during the boot window where firmware *claims* DMA protection is active but the IOMMU/VT-d translation has not actually been programmed.

## Mechanism

!!! note "Invariant: protection is only real once the IOMMU is *programmed and locked*, not when a flag says so"
    DMA lets a bus-mastering device (PCIe, Thunderbolt/USB4) read and write host RAM
    without CPU involvement. The only thing standing between such a device and arbitrary
    physical memory is the **IOMMU** (Intel VT-d / AMD-Vi): a hardware "memory firewall"
    that translates and gates device-originated memory accesses against per-device page
    tables.

    The boot sequence has a structural ordering problem. Early UEFI phases (PEI, then DXE)
    bring up PCIe and other DMA-capable controllers, but the IOMMU translation tables are a
    separate, later initialization step. **Any interval where bus mastering is possible but
    the IOMMU is not yet enforcing creates a pre-IOMMU window.** A device that is mastering
    during that window sees flat, unprotected physical memory.

    The disclosed flaw (CERT/CC VU#382314, Dec 2025) is worse than a timing race: affected
    firmware sets the ACPI/Windows signal that **Kernel DMA Protection is active**, so the OS
    trusts that the pre-boot IOMMU was configured — while the firmware never actually enabled
    the IOMMU translation. CERT/CC calls this a "Sleeping Bouncer": the guard appears on duty
    but is not. The broken invariant is *"a positive DMA-protection indication implies the
    IOMMU is enforcing"* — here that implication does not hold.

## Walkthrough

The attack reuses the classic external-DMA toolchain (PCILeech-class hardware over a
Thunderbolt/PCIe link). The novelty in VU#382314 is purely that the window stays open even
on machines reporting protection. Representative, illustrative steps only:

1. **Confirm the firmware's claim.** On a victim-class machine, the OS reports DMA protection
   as enabled even though the pre-boot IOMMU was never programmed:

   ```text
   # Windows: System Information (msinfo32)
   Kernel DMA Protection            On
   Virtualization-based security    Running
   ```

   This is exactly the misleading signal: the OS surface says "On", the early firmware never
   enforced it.

2. **Attach a DMA-capable device early.** A malicious PCIe endpoint or a Thunderbolt device
   presenting a bus-mastering function is connected. Because the IOMMU is not translating
   during the window, the device's memory requests hit physical RAM directly.

3. **Read/scan physical memory** with an off-the-shelf direct-memory tool over the link
   (conceptually):

   ```text
   # illustrative pcileech-style probe (do not weaponize)
   pcileech dump -min 0x0 -max 0x100000000 -out early_ram.bin
   ```

   ??? example "What this exposes during the window"
       Before OS protections load, RAM contains boot-stage secrets and writable structures:
       UEFI variable/boot-script state, key material in transit, and code pages that, if
       overwritten, allow pre-boot code injection. CERT/CC notes an attacker "could inject
       code unnoticed, even when security settings on the host appeared to be enabled."

4. **(Modification path)** Because the window allows writes, an attacker can patch boot-stage
   code or data to persist control, conceptually similar to the firmware-stage tampering in
   [uefi-software-dma-attack-against-firmware-security.md](uefi-software-dma-attack-against-firmware-security.md)
   and [s3-boot-script-tampering.md](s3-boot-script-tampering.md).

## Detection

- **Verify enforcement, not the indicator.** Do not trust the OS "Kernel DMA Protection: On"
  string alone. On affected platforms it is set without the IOMMU being programmed. Audit
  firmware version against the vendor advisory (per-vendor CVEs below).
- **Firmware integrity / measured boot.** A device that modifies boot-stage code during the
  window will change subsequent measurements; compare TPM PCRs against a known-good baseline
  to catch tampering.
- **Physical/port telemetry.** Log Thunderbolt/USB4 and PCIe hot-plug events; an unexpected
  bus-mastering endpoint appearing around boot is a strong indicator.
- **Firmware analysis.** Static review of DXE drivers can confirm whether VT-d/AMD-Vi DMAR
  setup and the protection-reporting path are consistent — the root cause here was reporting
  protection without enabling it.

## Mitigation

- **Patch firmware.** Apply the vendor BIOS/UEFI updates that correct the IOMMU
  initialization sequence (CERT/CC VU#382314): ASUS (CVE-2025-11901), GIGABYTE
  (CVE-2025-14302), MSI (CVE-2025-14303), ASRock (CVE-2025-14304).
- **Enable full IOMMU DMA protection** where the firmware exposes it (e.g. ASUS guidance:
  set "IOMMU DMA Protection" to *Enable with Full Protection*).
- **Constrain physical access.** External-DMA attacks require physical proximity / a port;
  disable unused Thunderbolt/PCIe slots, set Thunderbolt security to user-authorization, and
  protect against opening the chassis.
- **Defense in depth at the OS.** Kernel DMA Protection plus IOMMU-backed device isolation is
  effective *once enforced*; pre-boot authentication (so secrets are not unsealed into RAM
  during an unprotected window) further reduces what a successful read can recover.

## References

- [CERT/CC VU#382314 — UEFI firmware modules prevent IOMMU initialization](https://kb.cert.org/vuls/id/382314)
- [The Hacker News — New UEFI Flaw Enables Early-Boot DMA Attacks](https://thehackernews.com/2025/12/new-uefi-flaw-enables-early-boot-dma.html)
- [BleepingComputer — New UEFI flaw enables pre-boot attacks](https://www.bleepingcomputer.com/news/security/new-uefi-flaw-enables-pre-boot-attacks-on-motherboards-from-gigabyte-msi-asus-asrock/)
