# Baton Drop: Windows boot manager rollback (CVE-2022-21894)

> A Secure Boot bypass that rolls back to an old, still-trusted Windows boot manager and uses BCD memory-truncation options to remove the serialized Secure Boot policy from memory before it is enforced.

## Mechanism

!!! note
    Secure Boot's invariant is that every boot application is measured against a
    **serialized Secure Boot policy** before it runs. Baton Drop
    (CVE-2022-21894) breaks the invariant via a **time-of-application bug**:
    the serialized Secure Boot Policy is **allocated when a boot application is
    loaded** — *before* configuration from the Boot Configuration Data (BCD) is
    applied. By supplying BCD options that remove or relocate that memory, an
    attacker can make the policy disappear from the accessible memory map so that
    later integrity checks operate as if Secure Boot were off, even though
    firmware still reports it enabled.

    Crucially the bug is in **validly Microsoft-signed** Windows 8.x-era boot
    managers. Because Secure Boot trusts a signature, not a version, those
    binaries stay trusted until they are explicitly revoked in the firmware
    Forbidden Signature Database (DBX). An attacker simply **brings their own
    copy** of a vulnerable-but-signed `bootmgr`/`bootmgfw.efi` and a crafted BCD
    — a *rollback* — and the firmware happily loads it. This is the initial
    foothold the [BlackLotus Secure Boot bypass](blacklotus-secure-boot-bypass.md)
    bootkit uses in the wild.

The abused BCD boot options:

- **`truncatememory`** — removes all memory above a specified physical address
  from the memory map. Applied after the policy is allocated, it can drop the
  serialized Secure Boot policy out of the map entirely.
- **`avoidlowmemory`** — forces allocations above a specified address, helping
  position the policy at a predictable, truncatable location.

## Walkthrough

This walkthrough is conceptual and based on already-disclosed, patched public
research (Wack0's PoC). Do not target systems you do not own.

The exploit chain, at a high level:

1. **Drop a vulnerable, signed boot manager** onto the EFI System Partition —
   a Windows 8.x-era `bootmgr` / `bootmgfw.efi` that is still trusted by Secure
   Boot but carries the CVE-2022-21894 bug.

2. **Craft a BCD** that uses the memory-map options so the serialized Secure
   Boot policy is removed before enforcement. Conceptually:

   ```text
   bcdedit /store <ESP-BCD> /set {bootmgr} truncatememory  0x<addr>
   bcdedit /store <ESP-BCD> /set {bootmgr} avoidlowmemory  0x<addr>
   ```

3. With the policy gone from memory, the boot manager treats integrity
   enforcement as disabled, allowing dangerous boot options that Secure Boot
   would normally forbid — e.g. `nointegritychecks`, `testsigning`,
   `bootdebug` — to take effect.

4. **Load an unsigned/self-signed payload** through the now-unguarded path
   (in the public PoC, `hvloader` is used to load a self-signed `mcupdate.dll`
   whose entry point runs **before `ExitBootServices`**, i.e. while still in the
   trusted firmware boot environment).

The net result: arbitrary code runs in the boot environment with Secure Boot
still reporting "enabled," establishing pre-OS persistence.

!!! warning
    Microsoft patched the bug in January 2022, but the **vulnerable signed
    binaries were not initially revoked in DBX**, so a fully patched machine
    remained exploitable by simply supplying an old signed boot manager. Real
    revocation is what later updates (KB5025885, see CVE-2023-24932) address —
    patching the code is not enough when the rollback target stays trusted.

## Detection

Indicators include unexpected `bootmgr`/`bootmgfw.efi` copies on the EFI System
Partition that do not match the OS version, BCD stores containing
`truncatememory` / `avoidlowmemory` / `nointegritychecks` / `testsigning`, and
boot-time integrity anomalies. Microsoft published hunting guidance for the
BlackLotus campaign that leans on ESP file analysis and boot configuration log
review.

## Mitigation

The durable fix is **revocation, not patching**: add the vulnerable boot
managers' signatures to the firmware DBX so the rollback target is no longer
trusted. This is exactly the multi-step DB/DBX update flow delivered for the
follow-on [BlackLotus Secure Boot bypass](blacklotus-secure-boot-bypass.md)
(CVE-2023-24932 / KB5025885). Enabling BitLocker with a TPM+PIN and HVCI raises
the bar against the post-exploitation steps.

## References

- [baton drop (CVE-2022-21894) — Wack0 PoC and analysis (GitHub)](https://github.com/Wack0/CVE-2022-21894)
- [Guidance for investigating attacks using CVE-2022-21894: The BlackLotus campaign — Microsoft Security Blog](https://www.microsoft.com/en-us/security/blog/2023/04/11/guidance-for-investigating-attacks-using-cve-2022-21894-the-blacklotus-campaign/)
- [BlackLotus UEFI bootkit: Myth confirmed — ESET WeLiveSecurity](https://www.welivesecurity.com/2023/03/01/blacklotus-uefi-bootkit-myth-confirmed/)
