# Intel Boot Guard bypass / key leak (MSI breach)

> The 2023 MSI breach leaked OEM Boot Guard signing keys (KM/BPM), undermining the hardware root of trust that Boot Guard relies on to verify early firmware on affected platforms.

## Mechanism

!!! note "Broken invariant"
    Intel Boot Guard's invariant is that **only firmware signed by the OEM's keys, chained to a hash fused into hardware, may run at the earliest boot stages**. If the OEM's private signing keys leak, an attacker can produce firmware that satisfies that signature check — so the verified-boot guarantee collapses for every device whose fused root trusts the leaked key.

Boot Guard establishes a hardware root of trust before the OS or even the main UEFI firmware runs. The CPU's Authenticated Code Module (ACM) verifies the **Key Manifest (KM)** and **Boot Policy Manifest (BPM)**; the hash of the OEM's public key is burned into one-time-programmable field-programmable fuses (FPFs) on the platform. The OEM holds the corresponding **private** KM/BPM keys. In April–May 2023 the Money Message ransomware actor breached MSI and published internal source and signing material; analysis (Binarly and others) found private Boot Guard KM/BPM keys for a large set of MSI products spanning Intel 11th–13th gen platforms, plus firmware image signing keys.

The damage is structural, not a software bug: because the trust anchor is fused into hardware and cannot be revoked or rotated on already-shipped devices, the leaked keys are compromised for the lifetime of those boards. An attacker with such a key could sign a malicious firmware image / bootkit that passes Boot Guard verification, defeating Secure Boot, bootkit defenses, and anything that assumes firmware integrity below the OS. This is the same class of consequence explored in `boot-guard-toctou-vulnerability.md` and the broader UEFI implant work in `uefi-firmware-implant-in-spi-flash.md`.

## Walkthrough

!!! warning "Conceptual only — no signing material, keys, or images are reproduced"
    - Boot Guard chains trust: fused public-key hash → KM → BPM → verified firmware boot block.
    - The leaked private KM/BPM keys let an attacker re-sign a modified firmware image so the BPM/KM verification still succeeds on devices whose FPFs trust that key.
    - A maliciously signed firmware image flashed to SPI (via physical access, a firmware-update path, or a write-protection misconfiguration — see `spi-flash-bios-write-protection-misconfig.md`) would then pass Boot Guard and execute below the OS.
    - Because the root is in hardware fuses, affected devices cannot simply "rotate the key"; remediation depends on the OEM and the device generation.

The leak's severity stems from breadth (many models/SKUs and other downstream vendors reportedly affected) combined with the irrevocability of a hardware-fused trust anchor.

## Detection

- This is primarily a supply-chain/firmware-integrity exposure; detection focuses on **firmware change** rather than a runtime exploit signature.
- Use firmware-integrity tooling (e.g., CHIPSEC) to check Boot Guard configuration, SPI flash write protections, and to capture/compare firmware images against known-good baselines; flag unexpected changes to the boot block.
- Measured boot / TPM PCRs: monitor PCR0–PCR7 for changes across reboots that are not explained by an authorized firmware update. Unexpected PCR drift can indicate firmware tampering.
- Inventory affected models and track OEM advisories; treat impacted devices as having a weakened firmware root of trust when making trust decisions (e.g., for high-assurance roles).

## Mitigation

- Apply OEM (MSI/Intel) firmware updates and follow vendor advisories for affected SKUs; where the OEM can constrain or update boot policy on a generation, prioritize those devices.
- Harden the flashing path so a signed-but-malicious image cannot be written easily: enforce SPI flash write protection correctly (`spi-flash-bios-write-protection-misconfig.md`), lock down firmware update channels, and require physical-presence/authenticated updates.
- Defense in depth above firmware: enable Secure Boot, VBS/HVCI (`hypervisor-protected-code-integrity.md`), and measured boot so a firmware compromise has the best chance of being detected or contained higher in the stack; retire or segregate hardware whose root of trust is known-compromised for sensitive workloads.
- For procurement/asset management: factor known key-leak exposure into device lifecycle decisions, since a fused-key compromise cannot be patched away on existing hardware.

## References

- [Help Net Security: MSI's firmware, Intel Boot Guard private keys leaked](https://www.helpnetsecurity.com/2023/05/08/msi-private-keys-leaked/)
- [Binarly: Leaked MSI source code with Intel OEM keys — software supply chain impact](https://www.binarly.io/blog/leaked-msi-source-code-with-intel-oem-keys-how-does-this-affect-industry-wide-software-supply-chain)
- [BleepingComputer: Intel investigating leak of Intel Boot Guard private keys after MSI breach](https://www.bleepingcomputer.com/news/security/intel-investigating-leak-of-intel-boot-guard-private-keys-after-msi-breach/)
- [The Hacker News: MSI data breach — private code signing keys leaked](https://thehackernews.com/2023/05/msi-data-breach-private-code-signing.html)
