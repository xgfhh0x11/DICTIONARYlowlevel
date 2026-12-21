# FireWire DMA attack

> Present a fake SBP-2 device over IEEE 1394 (FireWire) so the victim grants DMA, then read/write the lower 4 GB of physical RAM directly — bypassing the CPU to unlock logins and defeat disk encryption.

## Mechanism

!!! note "DMA bypasses the CPU and the OS"
    FireWire (IEEE 1394) was designed for high-throughput peripherals and grants
    connected devices **direct memory access** so data moves without CPU
    involvement. The OHCI 1394 controller therefore lets a bus device read and
    write host physical memory. Classic FireWire controllers expose a 32-bit
    physical request space, so an attacker device can reach the **lower 4 GB** of
    RAM. Without an IOMMU constraining the device, that is unrestricted host
    memory access from an untrusted peripheral.

    To get DMA granted, the attacker advertises an **SBP-2** (Serial Bus Protocol
    2) unit directory. SBP-2 storage devices legitimately need DMA for speed, so
    the victim OS enables physical DMA for the "device." The attacker then scans
    memory for known code/byte signatures (e.g. the password-check routine) and
    patches them.

This is the historical predecessor of modern DMA attacks such as
[Thunderclap](thunderclap.md) and [PCILeech](pcileech.md); the same IOMMU
defenses apply.

## Walkthrough

**1. Pose as an SBP-2 unit.** Using a tool such as Inception, configure the
attacking machine's 1394 controller to publish an SBP-2 unit directory so the
target enables DMA.

```text
$ inception
[*] FireWire SBP-2 unit advertised
[*] Target granted physical DMA (low 4 GB)
```

**2. Signature-scan for the target routine.** Search physical pages for the byte
pattern of the OS password / unlock check at known offsets.

```text
[*] Searching for unlock signature...
[+] Found at PA 0x...  (msv1_0 / pam / loginwindow)
```

**3. Patch to short-circuit the check.** Overwrite the comparison so any password
is accepted (or escalate privileges), then log in or unlock disk encryption.

??? example "Inception unlock module (conceptual)"
    ```text
    read pages -> match signature -> write patched bytes
    effect: authentication routine always returns success
    works against: Windows login, BitLocker/TrueCrypt/FileVault (powered-on,
    locked screen)
    ```

!!! warning "Requires a powered-on target and DMA-capable port"
    The attack needs physical access to a 1394 (or DMA-bridged Thunderbolt/
    ExpressCard/PC Card) port while the machine is **powered on** and keys are in
    RAM. It does not recover keys from a powered-off machine.

## Detection

- Unexpected 1394/SBP-2 device enumeration on a locked machine.
- IOMMU fault logs if remapping is enabled and the device reaches outside its map.

## Mitigation

- **IOMMU / VT-d DMA remapping** to confine peripheral DMA (the durable fix).
- **Disable FireWire SBP-2 DMA** (e.g. Windows DMA-port lockdown) or remove the
  controller driver.
- **Kernel DMA Protection** on modern platforms gates pre-boot/hotplug DMA.

## References

- Maartmann-Moe. *Inception* (FireWire/Thunderbolt DMA tool) — <https://github.com/carmaa/inception>
- *Attacking full-disk encryption with Inception.* LWN — <https://lwn.net/Articles/531920/>
- *Bypass full-disk encryption and passwords via FireWire.* jwz — <https://www.jwz.org/blog/2013/01/bypass-full-disk-encryption-and-passwords-on-any-powered-on-computer-via-firewire/>
