# faulTPM: Exposing AMD fTPMs' Deepest Secrets

> A voltage fault-injection attack against the AMD Secure Processor (AMD-SP/PSP) on Zen 2 and Zen 3 that compromises the firmware TPM's entire state, defeating TPM-only BitLocker with a few hours of physical access.

## Mechanism

faulTPM (Jacob, Werling, Buhren, Seifert, 2023; AMD bulletin **AMD-SB-4005**) shows that an AMD firmware TPM is only as trustworthy as the AMD Secure Processor that hosts it. The paper's central claim: "Attacking their Trusted Execution Environment can lead to a full TPM state compromise. We experimentally verify this attack by compromising the AMD Secure Processor, which constitutes the TEE for AMD's fTPMs."

!!! note "The broken invariant: an fTPM's secrets are sealed to a TEE that itself can be faulted"
    A discrete TPM is a separate chip; an **fTPM** is firmware running inside the AMD-SP, deriving all its key material from a **chip-unique secret** fused into the SoC. The security model assumes the AMD-SP boot chain (ASP Boot ROM secure boot) is uncompromisable, so the chip-unique seed never leaves the TEE. faulTPM breaks that assumption *physically*: the AMD SoC updates its core voltages over the **SVI2 (Serial Voltage Identification 2.0)** bus. By injecting crafted packets onto SVI2, an attacker forces a brief, precisely-timed drop in the AMD-SP's supply voltage, glitching an instruction during early boot and bypassing ASP secure-boot signature checks. Once arbitrary code runs on the AMD-SP, the attacker recovers the key-derivation seed, and from it derives every key the fTPM ever sealed. Crucially the paper notes this exposes "any cryptographic material stored or sealed by the fTPM regardless of authentication mechanisms such as Platform Configuration Register validation or passphrases" — PCR policy and PINs are enforced *by the same fTPM* whose root secret is now known, so they provide no protection. See [glitch.md](glitch.md) and [fault-probe.md](fault-probe.md) for the general fault-injection primitive.

## Walkthrough

This is the **public, disclosed** workflow from the PSPReverse `ftpm_attack` artifact repository (~$200 of hardware, a Teensy-class microcontroller driving the glitch, plus an SPI programmer and a logic analyzer). It is presented for defensive understanding; it requires physical access and is not a remote chain.

The documented six-phase flow:

```text
1. Dump the BIOS/SPI flash image with an SPI programmer (ROM backup).
2. Profile fault-injection parameters (glitch timing / voltage drop).
3. Build and flash a custom AMD-SP payload into the BIOS image (PSPTool).
4. Capture the extracted seed over SPI with a logic analyzer.
5. Run the glitch repeatedly until the payload executes successfully.
6. Decrypt the fTPM NVRAM and unseal sealed objects.
```

Decrypting NV storage and unsealing the BitLocker Volume Master Key, per the repo's tooling:

```bash
# Decrypt the fTPM NVRAM using the ROM backup + glitched-payload output
amdnvtool

# Recover the TPM-sealed BitLocker VMK from the NV objects
python tools/amd_ftpm2_unseal.py

# Mount the BitLocker volume with the extracted Volume Master Key
dislocker-fuse -K ideapad.vmk -V /dev/nvme0n1p3 /mnt
```

??? example "What the attack yields (from the public paper/repo)"
    ```
    # Extracted: the fTPM key-derivation seed (chip-unique).
    # Consequence: the complete internal fTPM state is recoverable;
    #   any sealed object can be unsealed offline, ignoring PCR policy
    #   and passphrases.
    # Demonstrated: first attack defeating Full Disk Encryption backed
    #   by an fTPM (BitLocker TPM-only protector) with 2-3 hours of
    #   physical access.
    ```

## Detection

- **Physical-access / tamper evidence.** faulTPM requires opening the chassis and attaching hardware to the SVI2 bus and SPI flash. Tamper-evident seals, chassis-intrusion switches, and asset checks are the realistic detectors; the attack leaves no software trace on the running OS.
- **No software telemetry.** Because the compromise occurs in the AMD-SP boot path before the OS runs, host EDR cannot observe it. A glitched, re-flashed BIOS may be detectable via firmware-measurement attestation that anchors outside the fTPM.
- **Boot anomalies.** Unexpected AMD-SP boot failures, repeated reboots, or BIOS checksum/flash changes during an attack window are weak indirect signals.

## Mitigation

!!! warning "TPM-only sealing is insufficient against a local attacker on affected parts"
    AMD-SB-4005 covers this class. The structural lesson: a TPM-only BitLocker protector trusts the fTPM root of trust, which faulTPM defeats with physical access on affected Zen 2 / Zen 3 parts.

- **Add a pre-boot secret the TPM does not hold.** Enable a **BitLocker PIN / passphrase** (TPM+PIN) or a startup key, so disk decryption requires a factor the glitched fTPM cannot supply.
- **Apply AMD firmware/AGESA updates** referenced by AMD-SB-4005 where available for affected platforms.
- **Physical security**: tamper-evident enclosures, restricted physical access, and chassis-intrusion detection raise the cost of the SVI2/SPI hardware attack.
- For high-assurance use, consider a discrete TPM or platforms with hardened secure-boot/voltage-glitch resistance. Related TPM-trust failures: [tpm-fail-tpm-meets-timing-and-lattice-attacks.md](../sidechannel/tpm-fail-tpm-meets-timing-and-lattice-attacks.md), [extracting-bitlocker-keys-from-a-tpm.md](extracting-bitlocker-keys-from-a-tpm.md).

## References

- [faulTPM: Exposing AMD fTPMs' Deepest Secrets (arXiv:2304.14717)](https://arxiv.org/abs/2304.14717)
- [PSPReverse/ftpm_attack — artifacts repository](https://github.com/PSPReverse/ftpm_attack)
- [AMD Security Bulletin AMD-SB-4005 — fTPM Voltage Fault Injection](https://www.amd.com/en/resources/product-security/bulletin/amd-sb-4005.html)
