# Option ROM attack

> Subverting the firmware that ships on a PCI/PCIe expansion card so attacker code executes during boot, below the OS, with optional persistence into platform firmware.

## Mechanism

!!! note
    A PCI/PCIe device may carry an **Option ROM** (expansion ROM): firmware that the
    platform BIOS/UEFI discovers during enumeration and executes during POST so the
    device can initialize itself (a NIC's PXE stack, a RAID controller's setup, a
    GPU's VBIOS). This code runs *before* the operating system, at high privilege,
    in the pre-boot environment. If the platform does not authenticate the Option
    ROM, an attacker who can write the card's ROM (or present a malicious device)
    gets arbitrary pre-boot code execution. Because it runs below the OS, such code
    can hook boot, tamper with attached storage, or write itself into UEFI runtime
    services for persistence that survives OS reinstall and disk replacement.

The class is long-standing (Heasman, Black Hat 2007, demonstrated EFI/Option-ROM
rootkits) and remains relevant: malicious Option ROMs are a recognized firmware
attack surface that legacy boot paths and unsigned expansion firmware leave open.
Thunderstrike-style attacks abused the lack of authentication on an Option ROM's
extension driver during boot.

## Walkthrough

The attack flow is: get code into the card ROM, let firmware run it at POST,
optionally persist into platform firmware.

```text
1. Acquire write access to a device's expansion ROM (flashable NIC/RAID/GPU,
   or a physically presented rogue PCIe/Thunderbolt device).
2. Build an Option ROM image with the legacy PCI ROM header / UEFI PE driver
   so firmware accepts and dispatches it during enumeration.
3. On boot, BIOS/UEFI maps and executes the ROM -> attacker code runs pre-OS.
4. (Optional) The ROM installs a UEFI Runtime Services hook or writes the SPI
   flash for persistence across OS reinstalls.
```

Inspecting Option ROMs on a running Linux system (read-only observation):

```bash
# Each PCI device that carries an expansion ROM exposes it via sysfs.
for r in /sys/bus/pci/devices/*/rom; do
  echo 1 | sudo tee "$r" >/dev/null          # enable ROM decode
  sudo cat "$r" > "$(dirname "$r" | xargs basename).rom"
  echo 0 | sudo tee "$r" >/dev/null
done
# A legacy PCI Option ROM begins with the 0x55 0xAA signature.
xxd device.rom | head -1
# 00000000: 55aa ....                          PCI expansion ROM header
```

## Detection

- Compare dumped Option ROM images against known-good vendor firmware hashes.
- Firmware measurement: TPM-backed measured boot records PCRs covering option
  ROMs; unexpected PCR values indicate tampering.
- UEFI memory forensics can spot rogue runtime-services hooks left by a ROM.

## Mitigation

- **UEFI Secure Boot** with Option ROM signature verification rejects unsigned
  expansion firmware on compliant platforms.
- Kernel DMA Protection / IOMMU and disabling legacy Option ROM execution limit
  rogue-device variants.
- Restrict who can flash device firmware; require signed firmware updates.

## References

- [Hacking the Extensible Firmware Interface (Heasman, Black Hat USA 2007)](https://blackhat.com/presentations/bh-usa-07/Heasman/Presentation/bh-usa-07-heasman.pdf)
- [Malicious code execution in PCI expansion ROM (Infosec Institute)](https://resources.infosecinstitute.com/topic/pci-expansion-rom/)
- [Executing custom Option ROM and persisting code in UEFI Runtime Services (casualhacking.io)](https://casualhacking.io/blog/2020/1/4/executing-custom-option-rom-on-nucs-and-persisting-code-in-uefi-runtime-services)
