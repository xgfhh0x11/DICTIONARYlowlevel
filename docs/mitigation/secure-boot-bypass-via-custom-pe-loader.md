# Secure Boot bypass via custom PE loader (CVE-2024-7344, Howyar reloader)

> A Microsoft-signed UEFI recovery application (`reloader.efi`) ships its own PE loader that loads an encrypted blob (`cloak.dat`) without any Secure Boot integrity check — turning a legitimately signed app into a universal Secure Boot bypass.

## Mechanism

!!! note
    Secure Boot's invariant is that *every* PE image executed in the pre-OS
    environment is verified against the firmware allow-list (DB) before it runs.
    The platform enforces this when code is loaded through the standard UEFI Boot
    Services `LoadImage()` / `StartImage()` path, which consult the Security2
    Architectural Protocol (`gSecurity2`) and reject anything not signed by a
    trusted key.

    CVE-2024-7344 breaks that invariant from *inside* a trusted, Microsoft-signed
    application. The recovery utility `reloader.efi` does **not** call
    `LoadImage`/`StartImage` for its next-stage payload. Instead it implements its
    **own custom PE loader** that maps and executes an embedded image directly,
    completely skipping the signature-verification call. Because `reloader.efi`
    itself is validly signed (via Microsoft's third-party UEFI CA), it loads fine —
    and then runs *arbitrary, unsigned* code of the attacker's choosing.

    The conceptual lesson: signing the *loader* is worthless if the loader then
    loads further code without re-checking signatures. Trust does not transit
    through a hand-rolled loader. This is the same class of failure as
    [`secure-boot-bypass-via-misused-nvram-variable`](secure-boot-bypass-via-misused-nvram-variable.md)
    and the BlackLotus rollback in
    [`baton-drop-windows-boot-manager-rollback`](baton-drop-windows-boot-manager-rollback.md):
    a signed UEFI component becomes the bypass primitive.

## Walkthrough

ESET's public disclosure (CVE-2024-7344) describes the flow at a conceptual
level — shown here only to aid detection and understanding:

- The custom loader inside `reloader.efi` looks for a payload file named
  **`cloak.dat`** on the EFI System Partition (ESP), in locations such as
  `\EFI\Microsoft\boot\` or `\EFI\boot\`.
- `cloak.dat` carries an embedded UEFI application obscured with trivial
  (single-byte XOR) encoding — not a cryptographic signature.
- The loader decodes the blob, manually maps the PE, and jumps to its entry
  point **without calling the Security2 protocol**, so no DB/DBX check ever runs.

??? example "High-level logical steps (representative, not a working exploit)"
    1. An attacker with administrative/root access stages the signed
       `reloader.efi` as a boot application on the ESP.
    2. They drop a crafted `cloak.dat` containing an unsigned UEFI bootkit.
    3. On reboot, firmware verifies and runs `reloader.efi` (legitimately signed).
    4. `reloader.efi`'s custom loader executes the unsigned payload from
       `cloak.dat`, achieving pre-OS code execution with Secure Boot still
       "enabled."

ESET reported the same vulnerable loader was shipped by multiple recovery-software
vendors (Howyar SysReturn and several others), so the single signed binary was a
broadly portable bypass. No in-the-wild exploitation was reported at disclosure,
but the technique is reusable to stage bootkits such as BlackLotus-class implants.

## Detection

- **ESP hygiene:** presence of `reloader.efi` and especially `cloak.dat` /
  `cloak64.dat` on the EFI System Partition is anomalous on a standard Windows
  install. Hunt for these filenames and for unexpected `.efi` applications.
- **Known-bad hashes:** the vulnerable `reloader.efi` binaries have published
  Authenticode hashes; alert on their presence.
- **Boot-config drift:** the firmware boot order or `BootXXXX`/`BootOrder` NVRAM
  entries pointing at a non-OS recovery loader.
- **Measured boot / TPM:** changes in PCR values (esp. PCR 4 — boot application
  measurements) versus a known-good baseline indicate an altered pre-OS chain.
- **dbx state:** verify the Microsoft January 2025 revocation hashes are actually
  present in the platform `dbx` (PowerShell `Get-SecureBootUEFI dbx`, or
  `dbxtool` on Linux); their absence means the machine is still exploitable.

## Mitigation

- **Apply the revocation.** Microsoft revoked the vulnerable application hashes
  via `dbx`/DBX updates shipped in the **January 14, 2025** Patch Tuesday. On
  fully-updated Windows this applies automatically; verify it landed.
- **Update the vendor software** to a fixed version (e.g. Howyar SysReturn
  `10.2.023_20240919` or later) so a non-vulnerable loader is what's installed.
- **Defense in depth:** keep BitLocker (TPM+PIN) and HVCI enabled so a
  post-exploitation bootkit faces additional barriers; monitor ESP integrity.
- **Design lesson for vendors:** never hand-roll a PE loader in a signed UEFI
  app — always defer to `LoadImage`/`StartImage` so Secure Boot verification runs
  on every stage.

## References

- [Under the cloak of UEFI Secure Boot: Introducing CVE-2024-7344 — ESET WeLiveSecurity](https://www.welivesecurity.com/en/eset-research/under-cloak-uefi-secure-boot-introducing-cve-2024-7344/)
- [ESET Research discovers UEFI Secure Boot bypass vulnerability — ESET Newsroom](https://www.eset.com/us/about/newsroom/press-releases/eset-research-discovers-uefi-secure-boot-bypass-vulnerability/)
- [New UEFI Secure Boot flaw exposes systems to bootkits, patch now — BleepingComputer](https://www.bleepingcomputer.com/news/security/new-uefi-secure-boot-flaw-exposes-systems-to-bootkits-patch-now/)
