# BlackLotus Secure Boot bypass (CVE-2023-24932)

> The in-the-wild UEFI bootkit that weaponized the Baton Drop rollback, enrolled its own key (MOK) for persistence, and disabled HVCI/BitLocker/Defender — and the KB5025885 DB/DBX revocation flow that remediates it.

## Mechanism

!!! note
    BlackLotus is the first publicly documented UEFI bootkit able to run on
    fully-patched, Secure Boot-enabled Windows. It chains two ideas:

    1. **Rollback** — it brings its own copies of legitimate but vulnerable,
       Microsoft-signed boot binaries and exploits
       [Baton Drop / CVE-2022-21894](baton-drop-windows-boot-manager-rollback.md)
       to remove the serialized Secure Boot policy from memory, so unsigned code
       runs in the pre-OS environment.

    2. **Self-trust (CVE-2023-24932)** — after exploiting once, it **enrolls its
       own self-signed certificate** into the `MokList` NVRAM variable (Machine
       Owner Key). From then on the Microsoft-signed shim trusts and loads the
       bootkit *without* re-exploiting the bug. The signature-trust invariant of
       Secure Boot — "load anything signed by a trusted key" — is turned against
       it: the attacker simply becomes a trusted key.

    The deeper problem is that the rollback target stays trusted as long as the
    old **Windows Production PCA 2011** certificate is in the firmware allow-list
    (DB). The fix, KB5025885, is therefore a **trust-anchor rotation**, not just
    a code patch: introduce a new signing CA, then revoke the old one.

## Walkthrough

Public ESET analysis describes the deployed artifacts (already-disclosed,
patched material — shown for defensive understanding only):

- Dropped legitimate-but-vulnerable signed binaries: `bootmgfw.efi`,
  `bootmgr.efi`, `hvloader.efi`.
- Self-signed payloads staged for the rollback, e.g. self-signed
  `mcupdate_GenuineIntel.dll` / `mcupdate_AuthenticAMD.dll`.
- A MOK installer that writes the attacker's certificate into `MokList` for
  persistent trust.

Post-exploitation, the bootkit disables defenses pre-OS:

- **HVCI**: sets the `Enabled` value under the
  `HypervisorEnforcedCodeIntegrity` registry key to `0`.
- **BitLocker**: calls `DisableKeyProtectors` (suspending protection).
- **Defender**: patches the entry points of `WdBoot.sys` and `WdFilter.sys` to
  return immediately, neutering the boot-time AV driver.

### Remediation: KB5025885 DB/DBX update flow

The mitigation rotates Secure Boot trust under
`HKLM\SYSTEM\CurrentControlSet\Control\Secureboot`, applied **in order** by
writing the `AvailableUpdates` REG_DWORD and triggering the update task:

```powershell
# Step 1: add the new "Windows UEFI CA 2023" certificate to the Secure Boot DB
reg add "HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Secureboot" `
    /v AvailableUpdates /t REG_DWORD /d 0x5944 /f
Start-ScheduledTask -TaskName "\Microsoft\Windows\PI\Secure-Boot-Update"
# (reboot; the boot manager is then re-signed under Windows UEFI CA 2023)

# Step 3: revoke trust in the old "Windows Production PCA 2011" via DBX
reg add "HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Secureboot" `
    /v AvailableUpdates /t REG_DWORD /d 0x80 /f
Start-ScheduledTask -TaskName "\Microsoft\Windows\PI\Secure-Boot-Update"
```

After Step 1 adds **Windows UEFI CA 2023** to the DB and the boot manager is
re-signed under it, Step 3's DBX revocation of **Windows Production PCA 2011**
makes the old vulnerable boot managers untrusted — closing the rollback path.

!!! warning
    Order is load-bearing and the operation is **irreversible** once DBX is
    written. Applying the DBX revocation (Step 3) *before* the device has a boot
    manager signed by Windows UEFI CA 2023 (Step 1) renders the device
    **unbootable**. Microsoft directs testing one device per hardware class
    first, because firmware bugs in the DBX update path can brick machines.

## Detection

ESP files that don't match the OS (extra `bootmgfw.efi`/`hvloader.efi` copies),
self-signed `mcupdate_*.dll`, attacker entries in the `MokList` NVRAM variable,
`HypervisorEnforcedCodeIntegrity\Enabled = 0`, and suspended BitLocker
protectors are strong indicators. Microsoft and the NSA published BlackLotus
hunting/mitigation guidance focused on these artifacts.

## Mitigation

Apply the KB5025885 DB update, re-sign/update the boot manager to Windows UEFI
CA 2023, then apply the DBX revocation of Windows Production PCA 2011 — in that
order. Keep BitLocker (TPM+PIN) and HVCI enabled so the post-exploitation
disable-steps are harder, and monitor `MokList`/ESP integrity.

## References

- [How to manage Windows Boot Manager revocations for CVE-2023-24932 (KB5025885) — Microsoft Support](https://support.microsoft.com/en-us/topic/how-to-manage-the-windows-boot-manager-revocations-for-secure-boot-changes-associated-with-cve-2023-24932-41a975df-beb2-40c1-99a3-b3ff139f832d)
- [BlackLotus UEFI bootkit: Myth confirmed — ESET WeLiveSecurity](https://www.welivesecurity.com/2023/03/01/blacklotus-uefi-bootkit-myth-confirmed/)
- [Guidance for investigating attacks using CVE-2022-21894: The BlackLotus campaign — Microsoft Security Blog](https://www.microsoft.com/en-us/security/blog/2023/04/11/guidance-for-investigating-attacks-using-cve-2022-21894-the-blacklotus-campaign/)
