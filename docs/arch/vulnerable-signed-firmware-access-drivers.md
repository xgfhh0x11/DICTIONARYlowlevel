# Vulnerable signed firmware-access drivers (Screwed Drivers / BYOVD)

> Eclypsium's "Screwed Drivers" showed that dozens of properly signed, vendor-certified Windows drivers expose raw hardware primitives — MSR/CR/DR, physical memory, PCI config, MMIO and I/O ports — letting an attacker proxy from Ring 3 to Ring 0 and into the firmware "negative rings" beneath the OS. Loading such a driver to abuse it is the **Bring Your Own Vulnerable Driver (BYOVD)** technique.

## Mechanism

!!! note
    Windows requires kernel drivers to be **signed**, and a code-signing
    certificate plus Microsoft attestation is treated as a trust anchor. The
    flaw is a *design* one, not a memory-safety bug: many OEM/utility drivers
    (BIOS flashers, overclocking and monitoring tools, diagnostic agents)
    deliberately expose IOCTLs that perform **arbitrary privileged hardware
    operations on behalf of any caller that can open the device**. Eclypsium's
    phrasing: these drivers "act as a proxy to perform highly privileged
    access to the hardware resources, such as read and write access to
    processor and chipset I/O space, Model Specific Registers (MSR), Control
    Registers (CR), Debug Registers (DR), physical memory and kernel virtual
    memory."

    The boundary that breaks: a low-privileged process never gets to touch
    those resources directly, but a signed driver does — so calling the
    driver's IOCTL is an indirect privilege escalation, "from user mode
    (Ring 3) to OS kernel mode (Ring 0)." Worse, several primitives reach
    **below** the OS: write access to physical memory + MMIO + MSRs lets an
    attacker reprogram SPI flash, touch the chipset, or reach SMM/firmware —
    the "negative firmware rings". Real malware (LoJax, Slingshot APT) abused
    this class to persist in firmware.

    BYOVD generalizes the idea: an attacker who is *already* admin but blocked
    by kernel protections (DSE, PPL, EDR self-protection) simply **drops a
    known-vulnerable but validly signed driver** onto the target and loads it,
    inheriting its hardware primitives without needing their own signing key.
    "Signed and Certified Does Not Mean Safe."

## Walkthrough

Defensive, illustrative — based on the public Eclypsium research and its
published driver list. A canonical primitive is **arbitrary physical-memory
read/write** exposed by an IOCTL.

**1. Acquire and load a vulnerable signed driver.** Examples enumerated by
Eclypsium include OEM/utility drivers such as `AsrDrv10x.sys` (ASRock),
`AsUpIO64.sys` (ASUS), the MSI `NTIOLib_X64.sys` / `NBIOLib_X64.sys` family,
`phymem64.sys` (Supermicro), Realtek `rtkio64.sys`, and the `WinRing0x64.sys`
hardware-monitor driver (described as a "wormhole driver by design"). An admin
attacker installs the service and starts it:

```text
sc create vuln binPath= C:\path\driver.sys type= kernel
sc start vuln
# device now openable, e.g. \\.\<DeviceName>
```

**2. Open the device and issue the privileged IOCTL.** The driver exposes
`DeviceIoControl` codes that map physical memory or read/write an MSR. A
physical-R/W driver typically takes a `{physical_address, size}` request and
returns/accepts a buffer:

```c
HANDLE h = CreateFileA("\\\\.\\<DeviceName>", GENERIC_READ|GENERIC_WRITE,
                       0, NULL, OPEN_EXISTING, 0, NULL);
PHYS_RW req = { .phys = target_pa, .len = 8 };
DeviceIoControl(h, IOCTL_MAP_PHYS, &req, sizeof req, buf, sizeof buf, &ret, 0);
```

**3. Escalate.** With physical R/W (or MSR write) the attacker can:

- locate and patch kernel structures (e.g. flip a token / `_EPROCESS` field),
- clear MSRs such as the `LSTAR`/SMEP-relevant control bits or disable
  protections, or
- write SPI flash / reprogram firmware for persistence beneath the OS.

The driver's valid signature means Driver Signature Enforcement permits the
load even though the code is dangerous — that is the entire point of BYOVD.

!!! warning
    The danger is not a per-driver exploit but a *class*: ~40+ drivers from
    16+ vendors (ASRock, ASUSTeK, AMD/ATI, Biostar, EVGA, Getac, GIGABYTE,
    Huawei, Insyde, Intel, MSI, NVIDIA, Phoenix, Realtek, SuperMicro, Toshiba)
    shipped functionally equivalent hardware-proxy primitives. Any one of them,
    even uninstalled on the target, can be dropped and weaponized.

## Detection

- **Driver load telemetry:** monitor `Service Control Manager` 7045
  (new kernel service) and Sysmon Event ID 6 (`ImageLoaded` of a driver) for
  known-vulnerable hashes / signers being loaded outside their installer.
- **Vulnerable-driver hash/blocklist matching:** compare loaded drivers
  against the Microsoft recommended driver block list and Eclypsium's
  published Screwed-Drivers list (SHA256 + signer).
- **Anomalous use of hardware IOCTLs:** a non-utility process opening a
  monitoring/BIOS driver's device and issuing physical-memory / MSR IOCTLs.
- **Firmware integrity drift:** unexpected SPI-flash writes indicate the
  primitive was used to reach the firmware rings.

## Mitigation

- Enable **Microsoft Vulnerable Driver Blocklist** (on by default in recent
  Windows; via WDAC/HVCI policy elsewhere) and **HVCI / memory integrity** so
  unsigned or blocklisted drivers cannot load.
- Enforce **WHQL / EV-signing discipline** and remove/avoid OEM utility
  drivers that expose raw hardware access; revoke certificates of known-bad
  drivers.
- Lock the firmware boundary independently (SPI write protection, BIOS lock,
  Boot Guard) so even kernel-level physical writes cannot trivially reflash.
- Application allow-listing and EDR self-protection to block dropping/loading
  of an attacker-supplied driver in the first place.

## References

- [Screwed Drivers — Signed, Sealed, Delivered (Eclypsium research)](https://eclypsium.com/research/screwed-drivers-signed-sealed-delivered/)
- [Screwed Drivers PDF (Eclypsium / DEF CON 27)](https://eclypsium.com/wp-content/uploads/Screwed-Drivers.pdf)
- [eclypsium/Screwed-Drivers — vulnerable driver list (DRIVERS.md)](https://github.com/eclypsium/Screwed-Drivers/blob/master/DRIVERS.md)
- [Microsoft recommended driver block rules](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/design/microsoft-recommended-driver-block-rules)
