# Secure Boot bypass via misused NVRAM variable (VU#806555, DTBios/BiosFlashShell)

> Microsoft-signed UEFI utilities (DTBios, BiosFlashShell) read an attacker-controllable NVRAM variable as a memory pointer, giving an arbitrary write that overwrites the global Secure Boot enforcement pointer (`gSecurity2`).

## Mechanism

!!! note
    Secure Boot enforcement is funneled through a single firmware structure: the
    **Security2 Architectural Protocol**, reached via the global pointer
    `gSecurity2`. Every image-authentication decision (`FileAuthentication`) goes
    through it. If an attacker can write to that pointer — redirecting it to a
    stub that always returns "authorized," or nulling the check — Secure Boot is
    effectively switched off for the rest of the boot.

    VU#806555 describes UEFI applications (DTResearch's **DTBios** and
    **BiosFlashShell**) that trust the contents of an NVRAM variable named
    **`IhisiParamBuffer`** and use its value as a *pointer for memory operations*.
    Because runtime NVRAM variables are attacker-writable when not locked, a
    crafted `IhisiParamBuffer` turns a routine "store a result here" operation
    into an **arbitrary write primitive**. The attacker aims that write at
    `gSecurity2`, neutralizing image authentication.

    The boundary crossed: a *signed* (Microsoft third-party UEFI CA) application
    treats unvalidated, externally-controlled persistent data as a trusted memory
    address. The signature proves who built the binary, not that its inputs are
    safe — so the signed binary becomes the exploitation tool. This is the same
    "signed component is the bypass" pattern as
    [`secure-boot-bypass-via-custom-pe-loader`](secure-boot-bypass-via-custom-pe-loader.md)
    and is tracked under [`secure-boot-bypass`](secure-boot-bypass.md).

## Walkthrough

CERT/CC VU#806555 (and the associated Binarly research, CVE-2025-3052) describe
the chain conceptually — for defensive understanding only:

- The attacker writes a crafted value into the **`IhisiParamBuffer`** runtime
  NVRAM variable (possible because it is not locked / remains writable at boot).
- A vulnerable, Microsoft-signed application (DTBios / BiosFlashShell) is staged
  on the ESP — a **Bring-Your-Own-Vulnerable-Binary** approach — and executed
  during boot even on a Secure Boot-enabled machine, because it is validly
  signed.
- The app dereferences the attacker-controlled pointer and performs a write the
  attacker directs at **`gSecurity2`** (the Security2 Architectural Protocol
  pointer).
- With the authentication path subverted, subsequent unsigned UEFI code — a
  bootkit — loads and runs while Secure Boot still appears enabled.

??? example "Why the variable is the lever"
    The flaw is not that the variable exists; it is that a *pointer-typed* value
    coming from mutable persistent storage is dereferenced without bounds or
    sanity checks. Any "parameter buffer" that doubles as an address is a latent
    arbitrary write whenever the storage is attacker-writable.

## Detection

- **ESP / firmware hunting:** unexpected `DtBios*.efi` or `BiosFlashShell*.efi`
  binaries staged as boot applications are anomalous on a normal system.
- **Known-bad hashes:** CERT/Microsoft published the Authenticode hashes of the
  affected binaries (14 hashes were slated for `dbx`); alert on their presence.
- **NVRAM anomalies:** unexpected writes to the `IhisiParamBuffer` variable
  (GUID `92E59835-5F42-4E0B-9A84-47C7810EA806`), or its persistence/writability
  at runtime when it should be locked.
- **Measured boot:** PCR drift (notably PCR 4/7) vs a known-good baseline,
  indicating an altered pre-OS chain or Secure Boot policy state.
- **dbx verification:** confirm the revocation hashes are present in the platform
  `dbx` (`Get-SecureBootUEFI dbx` on Windows, `dbxtool` on Linux).

## Mitigation

- **Apply the DBX revocation.** Microsoft added the affected binary hashes to the
  Forbidden Signature Database (DBX). Deploy the updated `dbx` via OEM BIOS
  updates, Windows Update, or LVFS (`fwupd`) and confirm it applied.
- **Update vendor firmware/BIOS** to a fixed build; DTResearch revoked the
  affected Microsoft-signed binaries.
- **Lock runtime NVRAM** where possible so variables like `IhisiParamBuffer`
  cannot be modified after boot policy is set.
- **Design lesson:** never treat persistent/NVRAM-sourced data as a trusted
  pointer; validate and bound all externally-influenced addresses before use.

## References

- [VU#806555: A Vulnerability in UEFI Applications allows for secure boot bypass via misused NVRAM variable — CERT/CC](https://kb.cert.org/vuls/id/806555)
- [Another Crack in the Chain of Trust: Uncovering (Yet Another) Secure Boot Bypass — Binarly](https://www.binarly.io/blog/another-crack-in-the-chain-of-trust)
- [New Secure Boot flaw lets attackers install bootkit malware, patch now — BleepingComputer](https://www.bleepingcomputer.com/news/security/new-secure-boot-flaw-lets-attackers-install-bootkit-malware-patch-now/)
