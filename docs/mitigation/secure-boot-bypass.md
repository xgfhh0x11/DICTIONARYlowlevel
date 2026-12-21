# Secure Boot bypass (general boot chain-of-trust subversion)

> The general class of techniques that subvert UEFI Secure Boot's measured chain of trust — running attacker code in the pre-OS environment while firmware still reports Secure Boot as enabled.

## Mechanism

!!! note
    UEFI Secure Boot establishes a **chain of trust**: firmware verifies each
    boot stage's signature against the allow-list (`db`) and forbidden-list
    (`dbx`) databases before transferring control. Each verified component is
    trusted to verify the next, from firmware to bootloader to OS loader to
    kernel. The invariant is "no unsigned/forbidden code runs before the OS."

    A Secure Boot **bypass** breaks that invariant without holding a trusted
    signing key. The recurring conceptual weaknesses are:

    1. **Trusting a signature, not a version.** A validly signed component that
       contains a vulnerability stays trusted until explicitly revoked, so an
       attacker can **bring their own** old-but-signed binary (rollback).
    2. **Signed code parsing unsigned input.** A trusted bootloader reads an
       *unsigned* config/data file and mishandles it (memory corruption), so
       attacker-controlled data becomes attacker-controlled code inside a
       trusted context.
    3. **Misused trusted variables / loaders.** Trusted code honors NVRAM
       variables or loads further modules in ways an attacker can steer.

    Because the offending binary is genuinely signed (or the bug is in signed
    code), firmware reports Secure Boot "on" while attacker code runs — the
    boundary is crossed *inside* the trusted set, not by forging trust.

## Walkthrough

Conceptual, drawn from publicly disclosed, patched research.

- **Signed-code-parses-unsigned-data (BootHole class).** A signed bootloader
  parses an unsigned configuration file and a parsing bug corrupts memory in the
  pre-OS environment (which lacks ASLR/DEP), yielding code execution under the
  bootloader's trust. See
  [BootHole / GRUB2 config buffer overflow](boothole-grub2-config-buffer-overflow.md).

- **Rollback to a vulnerable signed binary (Baton Drop class).** An attacker
  drops an older, still-trusted, vulnerable boot manager plus crafted boot
  configuration so enforcement is neutralized before it takes effect. See
  [Baton Drop / Windows boot manager rollback](baton-drop-windows-boot-manager-rollback.md),
  the foothold used by [BlackLotus](blacklotus-secure-boot-bypass.md).

A generic chain reads:

```text
1. Place a signed-but-vulnerable boot component on the EFI System Partition.
2. Supply unsigned config/data (or NVRAM state) that triggers the flaw or
   suppresses enforcement.
3. Gain code execution before ExitBootServices, while still trusted.
4. Disable downstream integrity (HVCI, driver signing) and persist as a bootkit.
```

!!! warning
    Patching the vulnerable code is **not sufficient** — as long as the old
    signed binary remains trusted, an attacker simply ships their own copy. The
    durable fix requires **revocation** in `dbx`, which is operationally risky
    (bricking, broken recovery media) and therefore rolled out slowly and in
    stages.

## Detection

Focus on the **EFI System Partition (ESP)** and boot configuration:
unexpected or version-mismatched bootloaders (`bootmgfw.efi`, `grub`, `shim`)
on the ESP; boot configuration data containing integrity-suppressing options;
changes to UEFI variables (`db`/`dbx`/`KEK`/`PK`) outside vendor updates; and
firmware/TPM **measured-boot** discrepancies — PCR values that no longer match a
known-good baseline are a strong signal of pre-OS tampering. Boot-integrity
attestation (TPM event logs), ESP file-integrity monitoring, and vendor hunting
guidance for known bootkit campaigns are the practical telemetry.

## Mitigation

- **Revoke, don't just patch:** apply firmware `dbx`/`db` updates that retire
  vulnerable signed bootloaders (staged, tested rollouts) so rollback targets
  are no longer trusted.
- **Measured boot + attestation:** use TPM-backed measured boot and remote
  attestation so a changed boot chain is detectable even when firmware reports
  Secure Boot enabled; bind disk encryption (BitLocker with TPM+PIN) to PCRs.
- **Defense in depth below the OS:** keep firmware current, enable
  [HVCI / hypervisor-protected code integrity](hypervisor-protected-code-integrity.md)
  and [Code Integrity Guard](code-integrity-guard.md) to limit post-foothold
  escalation.
- **Caveats:** revocation can break legacy media and recovery; some vulnerable
  components are too widely deployed to revoke quickly, leaving a long exposure
  window. Treat Secure Boot as a control to *attest*, not assume.

## References

- [There's a Hole in the Boot — BootHole (CVE-2020-10713), Eclypsium](https://eclypsium.com/blog/theres-a-hole-in-the-boot/)
- [Guidance for investigating attacks using CVE-2022-21894: The BlackLotus campaign — Microsoft Security Blog](https://www.microsoft.com/en-us/security/blog/2023/04/11/guidance-for-investigating-attacks-using-cve-2022-21894-the-blacklotus-campaign/)
- [How to manage Windows Boot Manager revocations for CVE-2023-24932 — Microsoft Support](https://support.microsoft.com/en-us/topic/how-to-manage-the-windows-boot-manager-revocations-for-secure-boot-changes-associated-with-cve-2023-24932-41a975df-beb2-40c1-99a3-b3ff139f832d)
