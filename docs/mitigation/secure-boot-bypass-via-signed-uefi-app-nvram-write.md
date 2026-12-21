# Secure Boot bypass via signed UEFI app NVRAM write (CVE-2025-3052)

> Binarly's analysis of a Microsoft-signed BIOS-flashing utility shows how reading an attacker-controlled NVRAM variable into a memory write disables Secure Boot via the `gSecurity2` pointer — a "bring your own vulnerable signed binary" bypass.

## Mechanism

!!! note
    CVE-2025-3052 is the catalogued vulnerability behind
    [VU#806555](secure-boot-bypass-via-misused-nvram-variable.md): a
    Microsoft-signed (third-party UEFI CA) UEFI application — a DTResearch
    BIOS-flashing utility (DTBios / AMI-derived, BRLY-DVA-2025-001) — uses the
    contents of the NVRAM variable **`IhisiParamBuffer`**
    (GUID `92E59835-5F42-4E0B-9A84-47C7810EA806`) as a pointer for memory
    operations.

    The security boundary that breaks is *input trust*, not signing. The binary's
    Microsoft signature lets it execute under Secure Boot, but its inputs — a
    runtime NVRAM variable any privileged actor can set — are unvalidated. By
    pointing that variable at the global **Security2 Architectural Protocol**
    pointer (`gSecurity2`), an attacker converts a benign write into an
    **arbitrary write** that disables image authentication for the rest of boot.

    Because the vulnerable module is itself signed, an attacker does **not** need
    to defeat Secure Boot to get it running — they simply **bring the signed,
    vulnerable binary** (a BYOVD-style move at the firmware layer) and let it
    perform the bypass. Once `gSecurity2` is subverted, unsigned bootkits load
    freely while Secure Boot still reports "enabled."

## Walkthrough

Per Binarly's public research (CVE-2025-3052, CVSS 8.2) and CERT/CC, the
conceptual chain — for defensive understanding only:

- The attacker sets a crafted value in the runtime NVRAM variable
  `IhisiParamBuffer`, which the vulnerable app will later treat as a write
  destination.
- The Microsoft-signed DTResearch utility is staged on the ESP and executed
  during boot; Secure Boot permits it because it is validly signed.
- The app dereferences the attacker-supplied pointer and performs a write aimed
  at **`gSecurity2`**, neutralizing the Secure Boot authentication path.
- Arbitrary unsigned UEFI code (a bootkit) then loads pre-OS, beneath the
  visibility of OS-level defenses.

??? example "Why this is hard to revoke cleanly"
    The fix is to add the vulnerable module hashes to the firmware `dbx`. Binarly
    and CERT/CC noted that the originally signed utility and several related
    binaries had to be revoked (multiple Authenticode hashes added to DBX), and
    DTResearch agreed to revoke its affected Microsoft-signed binaries. Until a
    machine's `dbx` carries those hashes, the signed binary still runs.

## Detection

- **Signed-but-anomalous binaries:** a DTResearch BIOS utility / DTBios image on
  the ESP of a machine where it has no business existing.
- **Published hashes:** alert on the Authenticode hashes that Microsoft slated
  for `dbx`; confirm those revocations are actually present
  (`Get-SecureBootUEFI dbx` / `dbxtool --list`).
- **NVRAM telemetry:** unexpected writes to `IhisiParamBuffer`
  (GUID `92E59835-5F42-4E0B-9A84-47C7810EA806`).
- **Measured boot:** TPM PCR drift (PCR 4 boot-app measurements, PCR 7 Secure
  Boot policy) against a known-good baseline.
- **Firmware integrity scanning** (e.g. Binarly/Eclypsium-style tooling) flagging
  the known-vulnerable module by hash.

## Mitigation

- **Apply DBX revocations.** Deploy the updated `dbx` (Microsoft/OEM/LVFS) that
  forbids the vulnerable DTResearch binaries, and verify it applied.
- **Update BIOS/firmware** to fixed builds (e.g. GIGABYTE and other OEMs shipped
  patched BIOS); apply DTResearch's revocations.
- **Lock NVRAM variables** so runtime-writable parameter buffers cannot be
  abused after the boot policy is established.
- **Vendor design lesson:** signed firmware must validate and bound all
  externally-sourced pointers/lengths; a signature is not input validation.

## References

- [CVE-2025-3052 — Wiz Vulnerability Database](https://www.wiz.io/vulnerability-database/cve/cve-2025-3052)
- [VU#806555 — CERT/CC](https://kb.cert.org/vuls/id/806555)
- [Another Crack in the Chain of Trust: Uncovering (Yet Another) Secure Boot Bypass — Binarly](https://www.binarly.io/blog/another-crack-in-the-chain-of-trust)
