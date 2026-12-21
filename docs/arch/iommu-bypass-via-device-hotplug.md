# IOMMU bypass via device hotplug

> A malicious hot-plugged peripheral (Thunderbolt/PCIe) reaches host memory even with the IOMMU enabled — because the IOMMU is off/passthrough by default, maps at coarse page granularity, leaves stale windows from lazy unmapping, or co-locates sensitive data in DMA buffers.

## Mechanism

!!! note "An enabled IOMMU is not the same as a confining IOMMU"
    The IOMMU is supposed to stop a peripheral from DMAing outside the buffers a
    driver assigned it. In practice several gaps let a hot-plugged device read or
    write memory it should never touch:

    - **Off / passthrough by default.** Windows, Linux and FreeBSD historically
      did not enable the IOMMU for Thunderbolt hot-plug by default (Linux added
      limited support in 5.0), trading security for performance — so a device
      attached at runtime often faces no remapping at all.
    - **Page-granularity sharing.** The IOMMU maps memory in **pages**, but kernel
      allocators (e.g. `kmalloc`) pack many objects onto one page. A device with a
      legitimate mapping to *its* buffer can read/write **adjacent objects on the
      same page** — sensitive data co-located with DMA buffers.
    - **Lazy/deferred unmapping.** For performance, OSes defer IOMMU TLB
      invalidation, leaving **stale, still-writable windows** to memory that has
      already been freed/reused.
    - **Message-field abuse.** Thunderclap showed that on Linux a malicious NIC
      could **bypass the enabled IOMMU outright** by setting certain option fields
      in the messages it sent.

    Because Thunderbolt tunnels raw PCIe, a hot-plugged "USB-C projector" or
    "power adapter" is really a DMA-capable PCIe device that exploits these gaps
    within seconds of being connected.

This is the modern, IOMMU-era successor to the [FireWire DMA attack](firewire-dma-attack.md)
and shares its toolchain with [PCILeech](pcileech.md); the foundational research
is [Thunderclap](thunderclap.md).

## Walkthrough

**1. Present a functional DMA peripheral.** Use an FPGA/Thunderbolt platform
(e.g. Thunderclap) that emulates a real device the OS will bind a driver to and
grant DMA mappings.

```text
[*] attach malicious NIC over Thunderbolt (raw PCIe tunnel)
[*] OS loads driver, sets up IOMMU mappings for the device's buffers
```

**2. Reach beyond the buffer.** Use page-granularity co-location to read adjacent
kernel objects, or exploit a stale lazy-unmap window, or malformed message fields
to escape the mapping entirely.

```text
[*] read same-page neighbours of granted buffer -> kernel pointers / data
[*] write a function pointer / task struct -> hijack kernel control flow
```

**3. Escalate.** Extract secrets (keys, hashes) or corrupt kernel structures to
gain code execution — demonstrated against macOS, FreeBSD, and Linux.

!!! warning "Kernel DMA Protection has its own windows"
    Even where **Kernel DMA Protection** is present, it only guards *after* the OS
    is up; pre-boot/firmware DMA is the firmware's responsibility, and any
    interval where the IOMMU is unconfigured (early boot, certain hotplug paths)
    is an opportunity. Coarse mappings and lazy unmaps remain even when it is on.

## Detection

- IOMMU fault logs (DMAR/AMD-Vi) when a device touches outside its map.
- Unexpected Thunderbolt/PCIe device enumeration on a locked or idle machine.

## Mitigation

- **Enable the IOMMU for hot-plug and use strict (non-deferred) invalidation**;
  avoid passthrough mode for external ports.
- **Bounce buffers / dedicated DMA pages** so device buffers never share a page
  with sensitive kernel objects (sub-page isolation in software).
- **Kernel DMA Protection** plus firmware (pre-boot) DMA protection and disabling
  unused Thunderbolt/PCIe hotplug.

## References

- Markettos et al. *Thunderclap: Exploring Vulnerabilities in Operating System IOMMU Protection via DMA from Untrustworthy Peripherals.* NDSS 2019 — <https://www.ndss-symposium.org/ndss-paper/thunderclap-exploring-vulnerabilities-in-operating-system-iommu-protection-via-dma-from-untrustworthy-peripherals/>
- *The Thunderclap vulnerabilities.* LWN — <https://lwn.net/Articles/782381/>
- Microsoft. *Kernel DMA Protection.* — <https://learn.microsoft.com/en-us/windows/security/hardware-security/kernel-dma-protection-for-thunderbolt>
