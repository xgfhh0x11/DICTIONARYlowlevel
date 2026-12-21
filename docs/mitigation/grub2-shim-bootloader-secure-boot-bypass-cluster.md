# GRUB2 shim/bootloader secure-boot bypass cluster (post-BootHole)

> A family of GRUB2 and shim memory-safety and verifier bugs disclosed after BootHole that each break the UEFI Secure Boot chain of trust at the bootloader layer.

## Mechanism

!!! note "The invariant being crossed"
    UEFI Secure Boot relies on an unbroken **chain of trust**: firmware verifies `shim` (signed by Microsoft's third-party UEFI CA), `shim` verifies GRUB2 (vendor cert), and GRUB2 is expected to verify the kernel and modules it loads before transferring control. The security invariant is that *no unsigned or attacker-controlled code executes in the privileged pre-OS environment*. A memory-safety bug in GRUB2 (or a verification gap in shim) lets an attacker who can influence early-boot inputs run arbitrary code **inside the already-trusted bootloader**, before the kernel's own protections exist. Because that code runs as trusted, it can then load an unsigned kernel, disable verification, or install a bootkit — collapsing the chain even though every signature technically validated.

The original **BootHole** (CVE-2020-10713) was a heap buffer overflow in GRUB2's `grub.cfg` token parser: GRUB2 treated a flex fatal-error condition as recoverable and kept copying oversized input into an undersized buffer. The post-BootHole code reviews then surfaced a recurring **cluster** of the same bug classes:

- **Buffer overflows** in network/path/option parsing — e.g., GRUB2's handling of crafted inputs in the 2022 round, and **CVE-2022-28737**, a buffer overflow in shim's `handle_image()` when loading a crafted EFI binary.
- **Use-after-free / freed-memory access** — e.g., **CVE-2022-28736** in the chainloader path.
- **Verifier bypass** — **CVE-2022-28735**, where GRUB2's `shim_lock` verifier failed to properly restrict file types, allowing **non-kernel files to be loaded** on shim-protected Secure Boot systems, bypassing the intended verification.
- **Network-stack parsing flaws** (e.g., IP/HTTP handling) in the same 2022 advisory family.

Each individually is "just" a bootloader bug, but because the bootloader is trusted, each yields a Secure Boot bypass.

## Walkthrough

Conceptual reproduction, generalized from the public advisories (US-CERT VU#174059, Red Hat/Arch/Canonical errata):

1. An attacker with administrative/physical access modifies a boot input that the signed bootloader will parse — historically the *unsigned* `grub.cfg`, or a crafted EFI image / network response.
2. The malformed input drives a memory-safety bug (overflow, UAF) or slips past a verifier gap inside the still-trusted GRUB2/shim.
3. The attacker gains code execution in the UEFI/boot environment with the bootloader's trust.
4. From there they load an unsigned kernel or implant a persistent bootkit, defeating Secure Boot without ever forging a signature.

!!! warning "Revocation is the hard part"
    Fixing the code is not enough: vulnerable signed binaries remain trusted until their hashes/certs are added to the UEFI revocation database (`dbx`) or revoked via **SBAT** generation numbers. Pushing revocations too early bricks systems still running old bootloaders, so the ecosystem must update GRUB2, shim, kernels, installers, and recovery media in a coordinated, staged sequence first.

## Detection

- **Boot integrity / measured boot:** TPM PCR measurements and remote attestation flag unexpected bootloader or configuration hashes.
- **Version & revocation auditing:** detect hosts still running pre-fix GRUB2/shim versions, or hosts whose `dbx`/SBAT revocation state lags the published baseline.
- **Unexpected `grub.cfg` or EFI System Partition changes:** file-integrity monitoring on the ESP and GRUB configuration.
- **Failed-boot / fallback patterns** after revocation rollout can indicate either an incompatible old binary or tampering.

## Mitigation

- **Patch GRUB2 and shim** to the fixed versions from your distribution (Red Hat, Canonical, Debian, SUSE, Oracle all shipped errata for the 2022 cluster).
- **Apply SBAT revocations / `dbx` updates** in the correct order so that downlevel, vulnerable bootloaders lose trust — only after the updated chain is in place.
- **Use SBAT** rather than per-hash `dbx` entries where possible; its generation-number model makes large-scale revocation tractable.
- **Enable measured boot + attestation** so a bypass that loads unexpected code is detected even if Secure Boot is subverted.
- **Restrict admin/physical access** to the boot configuration, since many of these require the ability to alter boot inputs.

See related entries: [BootHole — GRUB2 config buffer overflow](boothole-grub2-config-buffer-overflow.md), [BlackLotus Secure Boot bypass](blacklotus-secure-boot-bypass.md), [Baton Drop — Windows Boot Manager rollback](baton-drop-windows-boot-manager-rollback.md), and [Secure Boot bypass via custom PE loader](secure-boot-bypass-via-custom-pe-loader.md).

## References

- [There's a Hole in the Boot — Eclypsium (BootHole and the cluster)](https://eclypsium.com/blog/theres-a-hole-in-the-boot/)
- [VU#174059 — GRUB2 bootloader is vulnerable to buffer overflow — CERT/CC](https://www.kb.cert.org/vuls/id/174059)
- [CVE-2022-28735 — GRUB2 shim_lock verifier — Arch Linux Security](https://security.archlinux.org/CVE-2022-28735)
- [RHSA-2022:5095 — Red Hat GRUB2 security advisory](https://access.redhat.com/errata/RHSA-2022:5095)
