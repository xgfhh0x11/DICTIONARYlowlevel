# PCILeech

> Using an FPGA (or compromised PCIe device) to issue raw DMA reads/writes over PCIe into a target's physical memory, bypassing the OS to dump RAM, unlock logon, and inject code.

## Mechanism

!!! note
    A PCIe device that is bus-master capable can perform **Direct Memory Access**:
    it reads and writes host physical memory by emitting PCIe Transaction Layer
    Packets (TLPs), without involving the CPU or any driver on the target. If the
    platform's IOMMU is disabled, not configured, or enabled only late in boot, the
    device's DMA is not address-translation-restricted and it can touch arbitrary
    physical memory. PCILeech (Ulf Frisk) drives an FPGA that speaks raw PCIe TLPs,
    turning this hardware capability into a generic attack: full 64-bit physical
    memory read/write over the bus.

With arbitrary physical R/W and no driver footprint, PCILeech can scan kernel
structures, patch them, and pivot. Documented capabilities include removing OS
logon-password checks, loading unsigned drivers, executing code, and spawning a
SYSTEM/root shell against x64 UEFI, Windows, Linux, and FreeBSD targets. It pairs
with MemProcFS to expose target RAM as a navigable filesystem.

## Walkthrough

Hardware: an FPGA board flashed with PCILeech-FPGA bitstream (e.g. Screamer M2,
ZDMA), plugged into a target PCIe / M.2 / Thunderbolt slot. Then the attacker
host runs the PCILeech toolkit.

```bash
# Dump target physical memory over the FPGA DMA device
pcileech dump -device fpga -out target_ram.raw

# Search and patch: e.g. remove Windows logon password requirement
pcileech wx64_unlock -device fpga

# Mount target memory as a filesystem for live inspection (MemProcFS)
memprocfs -device fpga -mount M:
```

The FPGA emits raw TLPs, so the attacker can also do targeted physical reads/writes
at chosen addresses:

```text
Capability : full access to 64-bit physical address space via PCIe TLPs
Targets    : x64 UEFI, Windows, Linux, FreeBSD (no driver needed on target)
Primitives : dump RAM, patch kernel logon checks, load unsigned drivers,
             inject and execute code, spawn system shell
```

## Detection

- Unexpected PCIe device enumeration (especially on hot-pluggable Thunderbolt/M.2)
  and DMA from an unknown function are observable in platform logs.
- IOMMU fault logs spike when a rogue device's DMA hits protected ranges.

## Mitigation

- Enable the **IOMMU/VT-d/AMD-Vi** early and for all DMA-capable devices
  (Kernel DMA Protection on Windows, `iommu=force` on Linux) so device DMA is
  translation-restricted.
- Disable unused Thunderbolt/PCIe hot-plug, require user authorization for new
  devices, and use pre-boot DMA protection so the window before IOMMU setup is
  closed.

## References

- [PCILeech: Direct Memory Access (DMA) Attack Software (GitHub)](https://github.com/ufrisk/pcileech)
- [pcileech-fpga: FPGA modules for PCILeech DMA (GitHub)](https://github.com/ufrisk/pcileech-fpga)
- [Public FPGA Based DMA Attacking (Ulf Frisk, 34C3)](https://fahrplan.events.ccc.de/congress/2017/Fahrplan/system/event_attachments/attachments/000/003/434/original/34C3-Ulf-Frisk-Public-FPGA-Based-DMA-Attacking.pdf)
