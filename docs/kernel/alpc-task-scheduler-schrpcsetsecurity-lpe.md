# ALPC Task Scheduler SchRpcSetSecurity LPE (CVE-2018-8440)

> The Task Scheduler's ALPC interface exports `SchRpcSetSecurity`, which writes an attacker-supplied DACL to a path under `C:\Windows\Tasks` *without impersonating the caller*; combined with a hardlink, an unprivileged user rewrites the ACL of any file on the system and escalates to SYSTEM.

## Mechanism

!!! note "Why a missing impersonation makes a DACL setter a SYSTEM primitive"
    The Windows Task Scheduler service runs as SYSTEM and exposes an
    **ALPC** (Advanced Local Procedure Call) RPC endpoint. One of its methods,
    `SchRpcSetSecurity`, is meant to set the security descriptor (DACL) of a
    scheduled task. The implementation has two compounding flaws:

    1. **No permission check on the target.** `SchRpcSetSecurity` applies the
       caller-supplied DACL to a file under `C:\Windows\Tasks` without first
       verifying that the caller is allowed to change that object's security.

    2. **No impersonation.** When it touches the on-disk file, the service does
       *not* impersonate the (unprivileged) RPC caller — it operates with its
       own SYSTEM token. The kernel therefore performs the `SetSecurity` with
       SYSTEM authority.

    The invariant a privileged service must hold: **when acting on a
    resource on behalf of a client, impersonate that client so the kernel's
    access check uses the client's token, not the service's.** Task Scheduler
    breaks it here. Because any user can create files inside
    `C:\Windows\Tasks`, the attacker plants a file there and turns it into a
    **hardlink** pointing at an arbitrary, otherwise-protected target (a DLL or
    executable owned by SYSTEM/TrustedInstaller). When `SchRpcSetSecurity` is
    asked to set the DACL on the planted name, the SYSTEM service follows the
    hardlink and stamps the attacker-chosen DACL (e.g. *Everyone: Full Control*)
    onto the real target.

    Once the attacker controls the DACL of a file that a SYSTEM process will
    later read and execute, escalation is mechanical: overwrite that file with a
    malicious payload and trigger the SYSTEM process to load it. The public PoC
    chained the new write access into the **Print Spooler** path — a printer
    driver DLL (e.g. the per-printer `UpdateTask`/`PrintConfig` component) that
    the SYSTEM-level spooler loads — so that adding a printer ran attacker code
    as SYSTEM. The bug was dropped as a 0day by **SandboxEscaper** on 27 Aug
    2018, weaponized within days by the **PowerPool** malware crew, and patched
    11 Sep 2018.

    This is the Windows analogue of a UNIX "privileged daemon writes through an
    attacker symlink" (link-following / TOCTOU-class) bug: the corruption
    primitive is *file ACL rewrite*, the leverage is *no impersonation* + *user
    write access to a directory the service trusts*.

## Walkthrough

Step 1 — bind to the Task Scheduler ALPC endpoint and call the vulnerable
method. The public PoC reverse-engineered the local RPC interface and called
`SchRpcSetSecurity` directly:

```c
// SchRpcSetSecurity(path, sddl, flags) over the schedule-service ALPC port.
// 'path' is interpreted relative to the Tasks store; 'sddl' is the new DACL.
hr = SchRpcSetSecurity(
        L"..\\..\\..\\..\\<relative path into C:\\Windows\\Tasks\\hardlink>",
        L"D:(A;;FA;;;WD)",   // Everyone (WD) : Full Access (FA)
        0);
```

Step 2 — plant the hardlink. The attacker (unprivileged) can create files in
`C:\Windows\Tasks`, so create a hardlink there that resolves to the real,
SYSTEM-owned target whose ACL you want to seize:

```text
C:\Windows\Tasks\poc.job   --hardlink-->   C:\Windows\System32\<targetDLL>.dll
```

Step 3 — fire the call. Because the service does **not** impersonate and does
**not** check permission, it rewrites the DACL of the hardlink's *target*:

```text
Before:  <targetDLL>.dll  owner=TrustedInstaller, write denied to users
After:   <targetDLL>.dll  DACL = Everyone:Full   (attacker now owns the ACL)
```

Expected observable: `icacls C:\Windows\System32\<targetDLL>.dll` now shows
`Everyone:(F)`.

Step 4 — convert ACL control into SYSTEM code execution. Overwrite the now
attacker-writable DLL with a payload, then induce a SYSTEM process to load it.
The reference chain abused the print subsystem so that adding/refreshing a
printer caused the SYSTEM spooler to load the replaced driver DLL:

```text
copy payload.dll  C:\Windows\System32\<targetDLL>.dll     (overwrite)
Add-Printer / spooler refresh  ->  spoolsv.exe (SYSTEM) loads <targetDLL>.dll
->  payload runs as NT AUTHORITY\SYSTEM
```

Step 5 — verify. The payload (e.g. a `cmd.exe` spawn) runs in session 0 as
SYSTEM:

```text
whoami  ->  nt authority\system
```

??? example "Why the relative-path + hardlink combination is the whole trick"
    `SchRpcSetSecurity` was only ever supposed to touch a *task's* descriptor
    inside the scheduler's store. The PoC passes a path that escapes that store
    only as far as a file the **user can already create** (`C:\Windows\Tasks`),
    then relies on NTFS **hardlinks** to make that user-creatable name alias a
    file the user *cannot* normally modify. The privileged service does the
    forbidden write on the user's behalf because it never re-checks who is
    asking. Microsoft's fix added the missing access/impersonation checks so the
    DACL set is evaluated against the caller's token.

## Detection

- **File-integrity / EDR**: DACL changes (`SetSecurity`) on System32 DLLs, or
  new hardlinks created in `C:\Windows\Tasks` pointing outside the Tasks store,
  by a non-system process.
- **Spooler anomaly**: `spoolsv.exe` loading a freshly-modified driver DLL, or
  printer-add operations immediately following ACL changes.
- **PowerPool IOCs**: the in-the-wild campaign that weaponized this is
  documented by AV vendors; the dropped second stage modified Task Scheduler
  artifacts.

## Mitigation

- Apply the September 2018 cumulative update (fixes CVE-2018-8440) — it adds the
  missing permission/impersonation checks in `SchRpcSetSecurity`.
- Restrict / monitor write access to `C:\Windows\Tasks` and watch for hardlink
  creation there (link-following hardening).
- General defense for "no-impersonation" service bugs: privileged services must
  impersonate the client before touching client-named filesystem objects.

## References

- [CERT/CC VU#906424 — Microsoft Windows task scheduler ALPC local privilege escalation](https://www.kb.cert.org/vuls/id/906424)
- [Seqrite — CVE-2018-8440: Task Scheduler ALPC Zero-Day Exploit in the Wild](https://www.seqrite.com/blog/cve-2018-8440-task-scheduler-alpc-zero-day-exploit-in-the-wild/)
- [Metasploit — CVE-2018-8440 ALPC-TaskSched-LPE source](https://github.com/rapid7/metasploit-framework/blob/master/external/source/exploits/CVE-2018-8440/dll/ALPC-TaskSched-LPE/ALPC-TaskSched-LPE.cpp)
- [CVE Details — CVE-2018-8440](https://www.cvedetails.com/cve/CVE-2018-8440/)
