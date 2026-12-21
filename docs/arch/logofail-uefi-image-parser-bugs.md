# LogoFAIL UEFI image-parser bugs (CVE-2023-40238)

> Binarly's class of firmware vulnerabilities (LogoFAIL) in the UEFI DXE boot-logo image parsers; CVE-2023-40238 is the Insyde `BmpDecoderDxe` instance where a crafted RLE-compressed BMP triggers an integer signedness error and an arbitrary write during the DXE phase, before Secure Boot can defend.

## Mechanism

!!! note
    Modern UEFI firmware draws a vendor boot logo during the **DXE phase**, which
    means it ships **image parsers** (BMP, GIF, JPEG, PCX, TGA, PNG) that run in
    the most privileged early-boot context. The trust boundary that breaks is
    **data-to-firmware**: in many designs the logo image can be **replaced
    without re-flashing the protected SPI region** — it lives in an unprotected
    firmware volume, the EFI System Partition, or a logo store that an
    OS-level/physical attacker can write. So an attacker controls the bytes a
    privileged parser consumes, *before* Secure Boot is in a position to verify
    anything (Secure Boot does not cover the logo).

    The invariant that fails is **input validation in a parser running too
    early**. Binarly found 29 issues across the Insyde, AMI, and Phoenix parsers,
    15 of them exploitable for code execution. The general class: malformed
    image headers (dimensions, compression descriptors, chunk lengths) drive
    out-of-bounds writes / overflows in the decoder, and because the decoder runs
    in DXE the attacker gains arbitrary code execution at firmware level —
    persistent below the OS.

    For the **Insyde instance (CVE-2023-40238)**: parsing a crafted RLE4/RLE8
    BMP in `BmpDecoderDxe` hits an **integer signedness error involving
    `PixelHeight` and `PixelWidth`**, which lets the decode "copy data to a
    specific address during the DXE phase" — an arbitrary write primitive.

## Walkthrough

Conceptual reproduction from the public Binarly research and the Tianocore/Insyde
advisory; the parser flaw is shown illustratively, not as a bootkit.

**Planting the logo.** On affected systems the boot logo can be changed without
touching the write-protected BIOS region — e.g. by writing the logo to the
location the firmware reads it from. (Whether this needs a re-flash depends on
the platform; Binarly showed many do not.) The attacker stores a malicious BMP.

**Triggering the parser.** On next boot, DXE invokes `BmpDecoderDxe` to render
the logo and the signedness bug fires:

??? example "Conceptual shape of the BMP signedness error (CVE-2023-40238)"
    ```c
    /* BITMAPINFOHEADER carries signed biWidth/biHeight; RLE decode uses them. */
    /* Advisory: integer signedness error involving PixelHeight and PixelWidth */
    /* during RLE4/RLE8 decompression -> data copied to a specific address.    */
    INT32 PixelWidth  = Header->PixelWidth;   /* attacker controlled           */
    INT32 PixelHeight = Header->PixelHeight;  /* attacker controlled, signed   */

    /* RLE run-length copy uses these as bounds; a negative/oversized value     */
    /* makes the copy target / length escape the intended framebuffer.          */
    rle_decode(dst /* chosen address */, src, PixelWidth, PixelHeight);
    ```
    "Image parsing of crafted BMP logo files can copy data to a specific address
    during the DXE phase of UEFI execution" (advisory GHSA-5rp3-83j5-w2g4).

**Effect.** Arbitrary write during DXE, escalating to firmware-level code
execution that survives OS reinstallation (a UEFI implant primitive). Affected
hardware spans many vendors (Acer, Dell, Framework, Fujitsu, Gigabyte, HP,
Intel, Lenovo, MSI, Samsung, Supermicro per the disclosure). See
[LogoFAIL Phoenix image parser](logofail-phoenix-image-parser.md) and
[LogoFAIL additional parser CVEs](logofail-additional-parser-cves.md) for the
sibling instances.

!!! warning
    This summarizes patched issues. The DXE write is a real primitive but the
    full implant chain is intentionally omitted; treat this as the bug-class
    explanation, not a build recipe.

## Detection

- Firmware measurement/attestation: a tampered logo changes measured DXE
  components — monitor TPM PCRs and use a firmware-integrity scanner
  (e.g. Binarly/efiXplorer-style or vendor tools) to flag modified logo volumes.
- Watch for unauthorized writes to the logo store / unprotected firmware volumes
  or to the ESP location the firmware reads logos from.

## Mitigation

- Apply the vendor firmware updates fixing the parser (Insyde fix per
  CVE-2023-40238; coordinated December 2023 disclosure).
- Enforce SPI flash write protection and store the logo inside the
  signature-covered region so it cannot be swapped without authorized signing
  (relate to [SPI flash BIOS write-protection misconfig](spi-flash-bios-write-protection-misconfig.md)).
- Restrict/disable custom boot-logo features; verify Secure Boot and firmware
  capsule signing are enabled.

## References

- [Finding LogoFAIL: The Dangers of Image Parsing During System Boot — Binarly](https://www.binarly.io/blog/finding-logofail-the-dangers-of-image-parsing-during-system-boot)
- [CVE-2023-40238 — GitHub Advisory GHSA-5rp3-83j5-w2g4 (Insyde BmpDecoderDxe)](https://github.com/advisories/GHSA-5rp3-83j5-w2g4)
- [LogoFAIL — Wikipedia](https://en.wikipedia.org/wiki/LogoFAIL)
