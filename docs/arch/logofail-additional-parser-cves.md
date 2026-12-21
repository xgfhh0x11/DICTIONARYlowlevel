# LogoFAIL additional parser CVEs (CVE-2023-39538, CVE-2023-39539)

> The AMI-firmware instances of LogoFAIL: CVE-2023-39538 (crafted BMP logo) and CVE-2023-39539 (crafted PNG logo) in AMI AptioV; insufficient validation of a user-supplied logo image lets a local attacker reach the privileged DXE-phase image parser and corrupt firmware, leading to arbitrary code execution below the OS.

## Mechanism

!!! note
    AMI AptioV (built on TianoCore EDK II) renders a vendor logo during early
    boot using DXE-phase **image parsers**. The trust boundary that breaks is the
    same as the rest of the LogoFAIL class: a logo image — attacker-influenceable
    on affected platforms — is parsed by privileged firmware **before Secure Boot
    governs execution**, and Secure Boot does not measure/verify the logo.

    The invariant that fails is **input validation / type restriction on the
    uploaded logo**. The two AMI CVEs are file-format-specific instances:

    - **CVE-2023-39538** — a malicious **BMP** logo. The firmware does not
      sufficiently validate the BMP structure/headers/content and accepts the
      file (CWE-20 improper input validation, CWE-434 unrestricted file upload of
      a dangerous type).
    - **CVE-2023-39539** — a malicious **PNG** logo, the same class for the PNG
      parser.

    In both, a logo whose declared dimensions/chunk metadata are inconsistent
    with its payload drives an out-of-bounds access / heap overflow in the
    DXE-phase decoder. Because the decoder is privileged, the result is firmware
    code execution — persistent below the OS and surviving reinstall.

## Walkthrough

Conceptual reproduction from the public AMI/LogoFAIL advisories; parser internals
are illustrative only.

**Planting the logo.** An authenticated/local attacker supplies a crafted logo
through the platform's logo mechanism (the CVEs are described as "failure when
uploading a Logo image file"). CVE-2023-39538 uses a BMP; CVE-2023-39539 uses a
PNG.

**Triggering the parser.** On boot, AptioV's DXE image parser consumes the
crafted file and the missing validation lets the decode escape its bounds:

??? example "Conceptual shape of the AMI parser validation failure"
    ```text
    CVE-2023-39538 (AMI AptioV, BMP):
      unrestricted upload + insufficient validation of BMP structure/headers
      -> DXE-phase BMP decode reads/writes out of bounds.

    CVE-2023-39539 (AMI AptioV, PNG):
      same class for the PNG parser -> out-of-bounds / heap overflow on a
      crafted PNG during boot-logo rendering.

    Both: CWE-20 (improper input validation) + CWE-434 (dangerous-type upload),
    escalating to arbitrary code execution at firmware level.
    ```
    The exact decoder function/offset is not published in the open advisories;
    the public material gives the format (BMP / PNG), weakness classes, and
    impact (firmware ACE).

**Effect.** Arbitrary code execution at firmware level during boot — the same
below-OS implant outcome as the
[Insyde BMP instance](logofail-uefi-image-parser-bugs.md) and the
[Phoenix instance](logofail-phoenix-image-parser.md).

!!! warning
    Patched issues; the implant chain is intentionally omitted. Since the open
    advisories don't name the exact parser/offset, parser-internal details here
    are conceptual.

## Detection

- Firmware integrity attestation: a tampered logo changes measured DXE state —
  monitor TPM PCRs and run a firmware-integrity scanner.
- Watch for unauthorized writes to the logo store / unprotected firmware volumes
  and unexpected logo-upload activity.

## Mitigation

- Apply the AMI AptioV firmware updates for CVE-2023-39538 and CVE-2023-39539
  (coordinated LogoFAIL disclosure, December 2023) and the OEM BIOS built on
  them.
- Enforce SPI flash write protection and keep the logo in the signature-covered
  region (see
  [SPI flash BIOS write-protection misconfig](spi-flash-bios-write-protection-misconfig.md)).
- Restrict/disable custom boot-logo upload; verify Secure Boot and capsule
  signing are enabled.

## References

- [Finding LogoFAIL: The Dangers of Image Parsing During System Boot — Binarly](https://www.binarly.io/blog/finding-logofail-the-dangers-of-image-parsing-during-system-boot)
- [CVE-2023-39538 — Failure when uploading a Logo image file (AMI AptioV, BMP)](https://secalerts.co/vulnerability/CVE-2023-39538)
- [CVE-2023-39539 (AMI AptioV, PNG logo) — SentinelOne vulnerability database](https://www.sentinelone.com/vulnerability-database/cve-2023-39539/)
- [LogoFAIL — Wikipedia](https://en.wikipedia.org/wiki/LogoFAIL)
