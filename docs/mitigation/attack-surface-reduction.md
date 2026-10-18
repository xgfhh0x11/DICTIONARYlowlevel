# Attack Surface Reduction (ASR)

> A set of Microsoft Defender Antivirus rules that block common malware *behaviors* — such as Office spawning child processes or LSASS credential dumping — rather than specific files.

## Mechanism

!!! note
    ASR rules are **behavioral pre-execution and runtime blocks** enforced by
    Microsoft Defender Antivirus. The invariant they exploit is that a large
    fraction of real attacks funnel through a small set of suspicious actions:
    a Word document spawning `cmd.exe`, a macro calling Win32 APIs, a script
    launching downloaded content, or a process reading `lsass.exe` memory.
    Legitimate software *occasionally* does these things, but malware does them
    constantly — so each rule targets one such behavior, identified by a stable
    **GUID**, and decides Block / Audit / Warn at the moment the behavior occurs.

    Because the decision is on *behavior* and not on file hashes or signatures,
    ASR catches novel and fileless threats that signature scanning misses. The
    trade-off is false positives against benign line-of-business apps, which is
    why every non-standard rule is meant to be run in **Audit** mode first to
    collect telemetry before being flipped to **Block**.

Each rule runs in one of these modes (the numeric code is what configuration
methods write):

| Mode | Code | Effect |
|------|------|--------|
| Off / Disabled | 0 | Rule explicitly disabled (can cause policy conflicts). |
| Block / Activated | 1 | Behavior is blocked. |
| Audit | 2 | Acts as Block but only logs (events 1122/1125/1132/1134). |
| Not configured | 5 | Not enabled; like Disabled but conflict-free. |
| Warn | 6 | Blocks but the user may Unblock for 24 hours (1809+). |

## Walkthrough

ASR rules are addressed by GUID. A few representative rules from the Microsoft
Learn reference table:

| Rule | GUID |
|------|------|
| Block credential stealing from LSASS | `9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2` |
| Block all Office apps from creating child processes | `d4f940ab-401b-4efc-aadc-ad5f3c50688a` |
| Block Office apps from injecting code into other processes | `75668c1f-73b5-4cf0-bb93-3ecf5cb7cc84` |
| Block Win32 API calls from Office macros | `92e97fa1-2edf-4476-bdd6-9dd0b4dddc7b` |
| Block process creations from PSExec and WMI commands | `d1e49aac-8f56-4280-b9ba-993a6d77406c` |
| Block execution of potentially obfuscated scripts | `5beb7efe-fd9a-4556-801d-275e5ffc04cc` |
| Block abuse of exploited vulnerable signed drivers | `56a863a9-875e-4185-98a7-b882c64b5ce5` |

Enable a rule locally with PowerShell (PowerShell supports all ASR rules):

```powershell
# Audit first — log without blocking
Add-MpPreference -AttackSurfaceReductionRules_Ids d4f940ab-401b-4efc-aadc-ad5f3c50688a `
                 -AttackSurfaceReductionRules_Actions AuditMode

# After validating telemetry, switch to Block
Set-MpPreference -AttackSurfaceReductionRules_Ids d4f940ab-401b-4efc-aadc-ad5f3c50688a `
                 -AttackSurfaceReductionRules_Actions Enabled
```

Inspect the active state:

```powershell
PS> (Get-MpPreference).AttackSurfaceReductionRules_Ids
d4f940ab-401b-4efc-aadc-ad5f3c50688a
PS> (Get-MpPreference).AttackSurfaceReductionRules_Actions
1                # 1 = Block
```

Now a triggering action — an Office process trying to spawn a shell — is denied,
and Defender writes Event ID 1121 (block) / 1122 (audit) to the
**Microsoft-Windows-Windows Defender/Operational** log.

!!! warning
    File/folder exclusions "severely reduce ASR rule protection": an excluded
    path is allowed to run **and no event is recorded**. Prefer narrow per-rule
    exclusions over global ones, and never exclude broad directories to silence a
    noisy rule — fix the rule scope instead.

## Detection

ASR activity is observable in three places: Windows Event Viewer
(**Microsoft-Windows-Windows Defender/Operational**, event IDs 1121/1122/1125/
1126/1131/1132/1133/1134), the Microsoft Defender portal ASR rules report, and
advanced hunting:

```kusto
DeviceEvents
| where ActionType startswith "Asr"
| where ActionType endswith "Audited" or ActionType endswith "Blocked"
```

## Mitigation

Requirements that, if unmet, silently disable ASR: Microsoft Defender Antivirus
must be the **primary** AV in **Active** mode (not Passive/EDR-block/LPS/Off),
**real-time protection** must be on, and **cloud-delivered protection (MAPS)**
must be reachable. Attackers therefore commonly try to push Defender into Passive
mode, disable real-time protection, or sever cloud connectivity to neutralize
ASR; broad file exclusions accomplish the same evasion silently.

## References

- [Attack surface reduction (ASR) rules overview — Microsoft Learn](https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-overview)
- [Configure ASR rules and exclusions — Microsoft Learn](https://learn.microsoft.com/en-us/defender-endpoint/enable-attack-surface-reduction)
