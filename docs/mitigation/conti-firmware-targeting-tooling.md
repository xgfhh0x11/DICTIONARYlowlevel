# Conti firmware-targeting tooling (SPI / ME implants)

> Leaked Conti chats revealed the ransomware group building PoC tooling to fuzz Intel ME and plant SMM/SPI-flash implants for OS-invisible persistence.

## Mechanism

!!! note "Bug class / invariant"
    This is a **threat-actor capability** entry, not a single CVE. The security boundary
    being targeted is the trust placed in **platform firmware** (Intel Management Engine,
    SPI flash, SMM). Firmware runs **below** the OS and security products, so an implant
    there survives reinstalls/disk wipes and can silently modify the kernel from System
    Management Mode (ring -2). The leaked Conti material (per Eclypsium's analysis) shows
    the group fuzzing the ME interface for undocumented commands/flaws and exploring an
    SMM implant. The underlying invariant they sought to break: **firmware integrity and
    write-protection of SPI flash.** Where SPI write-protection is misconfigured, or a
    known ME vulnerability is unpatched, an attacker with sufficient OS privilege can
    flash a persistent implant.

## Walkthrough

High-level, conceptual (from public reporting and Eclypsium's writeup):

1. Gain high-privilege code execution on the host (the typical ransomware foothold).
2. Enumerate firmware: ME version, SPI flash write-protection state, exposed interfaces.
3. Where ME flaws or weak SPI protections exist, fuzz the ME interface to find
   undocumented commands or memory-corruption bugs.
4. Use a reachable bug to gain SMM/ME code execution and write a small implant into SPI
   flash or arrange an SMM hook.
5. The implant persists beneath the OS, re-establishing access and enabling stealthy
   kernel tampering — monetized by reselling access or re-deploying payloads.

!!! warning
    Eclypsium notes no *new* Intel vulnerabilities were required — the danger is unpatched
    ME firmware and weak SPI write-protection on real fleets. This is why firmware hygiene
    matters operationally.

## Detection

- Firmware-integrity attestation drift (e.g. measured-boot/TPM PCR changes,
  vendor firmware-integrity tooling flagging unexpected SPI contents).
- ME firmware version vs. vendor advisories; unexpected ME/HECI interface activity.
- SPI flash write events outside sanctioned BIOS-update windows.
- EDR: tools/utilities interacting with the ME (HECI driver), flashing utilities, or
  chipset programming interfaces from non-update contexts.

## Mitigation

- Keep platform/ME firmware patched per OEM and Intel advisories.
- Enforce SPI flash write-protection (see [SPI flash BIOS write-protection misconfig](../arch/spi-flash-bios-write-protection-misconfig.md))
  and lock the SPI controller (see [SPI controller not locked](../arch/spi-controller-not-locked.md)).
- Enable Boot Guard / verified boot and platform firmware-integrity attestation.
- Restrict and monitor access to the ME/HECI interface and flashing tools.

## References

- [Conti Targets Critical Firmware (Eclypsium)](https://eclypsium.com/blog/conti-targets-critical-firmware/)
- [Conti Leaks Reveal Ransomware Gang's Interest in Firmware-based Attacks (The Hacker News)](https://thehackernews.com/2022/06/conti-leaks-reveal-ransomware-gangs.html)
- [Leaks Show Conti Ransomware Group Working on Firmware Exploits (SecurityWeek)](https://www.securityweek.com/leaks-show-conti-ransomware-group-working-firmware-exploits/)
