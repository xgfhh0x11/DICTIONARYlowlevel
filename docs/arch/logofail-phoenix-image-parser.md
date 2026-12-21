# LogoFAIL Phoenix image parser (CVE-2023-5058)

> The Phoenix-firmware instance of LogoFAIL (CVE-2023-5058): improper input validation when Phoenix SecureCore processes a user-supplied boot splash-screen image, allowing denial of service or arbitrary code execution at firmware level during boot.

## Mechanism

!!! note
    Phoenix SecureCore, like the other major UEFI codebases, renders a boot
    **splash screen / logo** early in boot and ships an **image parser** that
    runs in the privileged DXE-era firmware context. The trust boundary that
    breaks is identical to the rest of the LogoFAIL class: the logo image is a
    piece of attacker-influenceable data parsed by privileged firmware **before
    Secure Boot governs execution**, and Secure Boot does not cover the logo
    image.

    The invariant that fails is **input validation of the splash image**. Per the
    advisory, CVE-2023-5058 is an *Improper Input Validation in the processing of
    a user-supplied splash screen during system boot*. A crafted image lets an
    attacker drive the parser out of its intended bounds, "potentially [allowing]
    denial-of-service attacks or arbitrary code execution." Because the parser
    runs in firmware, successful code execution is a foothold below the OS.

## Walkthrough

Conceptual reproduction from the public Phoenix advisory and Binarly research;
parser internals are kept illustrative.

**Planting the splash image.** As with the broader class, the boot splash image
can be supplied through the platform's logo mechanism (firmware volume / logo
store / ESP, depending on the system). The attacker stores a malformed image.

**Triggering the parser.** Phoenix SecureCore parses the user-supplied splash
screen during boot. The malformed image fails the missing/insufficient input
validation:

??? example "Conceptual shape of the input-validation failure (CVE-2023-5058)"
    ```text
    Advisory (Phoenix SecureCore Technology 4):
      "Improper Input Validation in the processing of user-supplied
       splash screen during system boot ... potentially allows
       denial-of-service attacks or arbitrary code execution."

    Class behavior: malformed image header/payload field (dimensions,
    compression/run-length descriptors, chunk lengths) is consumed without a
    bound, driving an out-of-bounds write / overflow in the DXE-phase decoder.
    ```
    The specific vulnerable image format and exact field are not published in the
    open advisory; the public material gives the bug class (improper input
    validation in image processing) and impact (DoS or ACE).

**Effect.** Denial of service or firmware-level arbitrary code execution during
boot — the same persistent, below-OS outcome as the
[Insyde BMP instance](logofail-uefi-image-parser-bugs.md) and the
[AMI parser CVEs](logofail-additional-parser-cves.md).

!!! warning
    Patched issue; the implant chain is intentionally omitted. Because the open
    advisory does not name the exact parser/offset, the parser-internal details
    here are conceptual.

## Detection

- Firmware integrity attestation: a tampered splash image changes measured DXE
  state — monitor TPM PCRs and run a firmware-integrity scanner.
- Watch for unauthorized writes to the logo/splash store or unprotected firmware
  volumes.

## Mitigation

- Apply the Phoenix firmware update for CVE-2023-5058 (coordinated LogoFAIL
  disclosure, December 2023) and the OEM BIOS update built on it.
- Enforce SPI flash write protection and keep the logo inside the
  signature-covered region (see
  [SPI flash BIOS write-protection misconfig](spi-flash-bios-write-protection-misconfig.md)).
- Disable custom boot-logo features where not needed; verify Secure Boot and
  capsule signing.

## References

- [Finding LogoFAIL: The Dangers of Image Parsing During System Boot — Binarly](https://www.binarly.io/blog/finding-logofail-the-dangers-of-image-parsing-during-system-boot)
- [CVE-2023-5058 (Phoenix SecureCore splash-screen processing) — Tenable](https://www.tenable.com/cve/CVE-2023-5058)
- [LogoFAIL — Wikipedia](https://en.wikipedia.org/wiki/LogoFAIL)
