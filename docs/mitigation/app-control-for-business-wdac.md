# App Control for Business / WDAC

> Windows' policy-driven code-integrity enforcement (formerly Windows Defender Application Control / Device Guard configurable code integrity): a machine-wide allowlist deciding which drivers and applications are permitted to load, enforced by the kernel's Code Integrity engine.

## Mechanism

!!! note "The invariant"
    Default Windows trusts any code an administrator can place on disk. App Control
    inverts that: code is denied by default and may run **only if it matches an
    explicit policy rule**. The enforcement point is the kernel's **Code Integrity
    (CI)** engine, which evaluates every image — kernel-mode drivers *and* user-mode
    binaries — at load time against a compiled policy. Because the check sits in the
    image-loading path, a binary that fails policy is never mapped executable, so an
    attacker who can write a malicious DLL/EXE/driver to disk still cannot get it to
    *run*. App Control policies apply to the **computer as a whole** and affect all
    users; they are not per-user. Code Integrity checks run very early in boot, so the
    kernel, boot drivers, and the policy itself are validated before untrusted code
    executes.

Rules can identify allowed code by:

- attributes of the **code-signing certificate** (publisher / signer);
- attributes from the file's signed metadata (Original Filename, version) or the
  **file hash**;
- the **reputation** of the app via Microsoft's **Intelligent Security Graph (ISG)**;
- the identity of the installing process (**managed installer**);
- the **file path** on disk (Windows 10 1903+);
- the process that launched the binary.

A **signed** App Control policy is the strongest form: it is designed to detect
administrative tampering (e.g. malware running as admin trying to swap the policy),
which results in a boot failure / bugcheck rather than silent bypass.

## Walkthrough

Policies are authored as XML, compiled to a binary `.cip`/`.p7b`, and deployed. The
`ConfigCI` PowerShell module drives creation:

```powershell
# 1. Generate a policy from a known-good "golden" reference machine
New-CIPolicy -Level Publisher -FilePath .\AppControl.xml `
             -ScanPath C:\ -UserPEs

# 2. Start in AUDIT mode — nothing is blocked, violations are only logged
Set-RuleOption -FilePath .\AppControl.xml -Option 3   # "Audit Mode"

# 3. Compile XML -> binary policy
ConvertFrom-CIPolicy -XmlFilePath .\AppControl.xml `
                     -BinaryFilePath .\AppControl.cip
```

Audit-mode violations surface in the event log, letting you find what an enforced
policy *would* block before you commit:

```
Event Viewer:
  Applications and Services Logs >
    Microsoft > Windows > CodeIntegrity > Operational
  Event ID 3076  (audit)   — would have been blocked
  Event ID 3077  (enforce) — blocked from loading
```

Flipping to enforcement removes option 3 and redeploys. On modern Windows the policy is
dropped to the CI policy store and refreshed:

```powershell
Set-RuleOption -FilePath .\AppControl.xml -Option 3 -Delete   # leave Audit
ConvertFrom-CIPolicy .\AppControl.xml .\AppControl.cip
# deploy to: C:\Windows\System32\CodeIntegrity\CiPolicies\Active\<GUID>.cip
CiTool --update-policy .\AppControl.cip                        # Win11
```

??? example "Blocked load at runtime"
    ```
    Log: CodeIntegrity/Operational  Event ID 3077
    Code Integrity determined that a process (\Device\...\evil.exe)
    attempted to load \??\C:\tools\evil.dll that did not meet the
    Enterprise signing level requirements or violated code integrity policy.
    ```

## Detection

- **CodeIntegrity/Operational** log: Event ID **3076** (audit, would-block) and
  **3077** (enforced block) name the offending image and the rule it violated.
- A signed policy that has been tampered with manifests as a **boot failure / bugcheck**
  rather than a silent allow, which is itself a tamper signal.

## Mitigation

App Control is itself a mitigation, but it has a documented attack surface:

!!! warning "Bypass classes"
    - **Allowlisted-but-abusable signed binaries** (LOLBins) — Microsoft maintains a
      *recommended block list* of signed executables (e.g. certain script hosts,
      `msbuild`, older vulnerable drivers) precisely because they can be coerced to run
      arbitrary logic while satisfying a publisher rule.
    - **Path rules** are weaker than signer/hash rules if the path is user-writable.
    - **Policy must be supported by hardware/boot trust** (Secure Boot, and ideally
      hypervisor-protected code integrity) to resist a kernel-level attacker; see
      `hypervisor-protected-code-integrity`, `code-integrity-guard`,
      `arbitrary-code-guard`, and `secure-boot-bypass`.

## References

- [App Control and AppLocker Overview — Microsoft Learn](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/appcontrol-and-applocker-overview)
