# CLFS zero-day EoP (CVE-2025-29824)

> A use-after-free in the CLFS kernel driver, exploited in the wild by Storm-2460 (PipeMagic) to elevate to SYSTEM and stage ransomware.

## Mechanism

!!! note "The invariant that is broken"
    CVE-2025-29824 is a **use-after-free** in the CLFS kernel driver — the sixth
    in-the-wild CLFS elevation-of-privilege bug since 2022. The exploit leaks
    kernel addresses via `NtQuerySystemInformation`, then leverages the
    use-after-free memory-corruption primitive together with `RtlSetAllBits` to
    overwrite the exploiting process's token privileges with `0xFFFFFFFF`
    (all privileges), escalating a standard user to SYSTEM. The boundary is
    crossed because a freed CLFS object is still referenced and its reuse is
    attacker-controllable (CWE-416). Windows 11 24H2 is reported **not affected**
    due to restricted access to the relevant class of information.

## Walkthrough

Conceptual reproduction drawn from the public Microsoft / MSTIC writeup.

1. Gain initial foothold; PipeMagic malware is staged (often downloaded via
   `certutil` from a compromised legitimate site).
2. Launch the CLFS exploit in-memory, hosted from `dllhost.exe`.
3. Use `NtQuerySystemInformation` to leak the kernel addresses needed for the
   corruption.
4. Trigger the CLFS use-after-free and use `RtlSetAllBits` to overwrite the
   process token with all privileges.
5. Inject into a SYSTEM process (`winlogon.exe`) to operate at SYSTEM.
6. Harvest credentials (procdump / dllhost injection against LSASS) and proceed
   to ransomware deployment.

## Detection

- BLF artifact: `C:\ProgramData\SkyPDF\PDUDrv.blf`.
- Command line `dllhost.exe -accepteula -r -ma lsass.exe` (LSASS dumping).
- Defense-evasion / ransomware commands: `bcdedit`, `wbadmin`, `wevtutil`.
- C2 domain `aaaaabbbbbbb.eastus.cloudapp.azure[.]com`; ransom note
  `!_READ_ME_REXX2_!.txt`.
- `certutil` downloading payloads from third-party / compromised sites.

## Mitigation

- **Apply the April 8, 2025 security updates** (CVE-2025-29824 is in CISA KEV —
  mandatory).
- Enable cloud-delivered protection and run EDR in block mode.
- Deploy attack-surface-reduction (ASR) rules (LSASS credential-theft,
  process-injection rules).
- Prefer Windows 11 24H2 (reported unaffected) and enforce least privilege /
  restrict `SeDebugPrivilege`.
- Monitor and alert on the listed IOCs (file paths, command lines, C2 domain).

## References

- [Exploitation of CLFS zero-day leads to ransomware activity (CVE-2025-29824) — Microsoft Security Blog](https://www.microsoft.com/en-us/security/blog/2025/04/08/exploitation-of-clfs-zero-day-leads-to-ransomware-activity/)
