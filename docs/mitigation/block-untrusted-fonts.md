# Block untrusted fonts

> A Windows process/system mitigation that stops GDI from loading fonts installed outside `%windir%\Fonts`, shrinking the kernel-mode font-parsing attack surface that drove many EOP exploits.

## Mechanism

!!! note
    Fonts are complex, attacker-influenceable data structures (OpenType/TrueType
    tables, embedded in web pages, documents and email). Historically GDI parsed
    them in **kernel mode** (`win32k.sys` / the font driver), so a single
    malformed glyph table could yield an elevation-of-privilege (EOP) primitive
    reachable remotely. The invariant this mitigation enforces is: *a process
    may only load fonts that are "system" fonts — those already installed in
    `%windir%\Fonts` — and must reject any "untrusted" (non-system) font.* By
    refusing to feed externally-supplied font files to the parser at all, the
    bug class is denied input rather than fixed case-by-case. The decision is
    enforced when GDI is asked to realize a font, covering both file-based and
    memory-based (embedded) fonts.

The per-process knob is `PROCESS_MITIGATION_FONT_DISABLE_POLICY`:

```cpp
typedef struct _PROCESS_MITIGATION_FONT_DISABLE_POLICY {
  union {
    DWORD Flags;
    struct {
      DWORD DisableNonSystemFonts     : 1;   // <-- block untrusted fonts
      DWORD AuditNonSystemFontLoading : 1;   // log via ETW, do not block
      DWORD ReservedFlags             : 30;
    } DUMMYSTRUCTNAME;
  } DUMMYUNIONNAME;
} PROCESS_MITIGATION_FONT_DISABLE_POLICY, *PPROCESS_MITIGATION_FONT_DISABLE_POLICY;
```

`DisableNonSystemFonts = 0x1` "prevent[s] the process from loading non-system
fonts"; `AuditNonSystemFontLoading = 0x1` "log[s] an ETW event when the process
attempts to load a non-system font" without blocking.

## Walkthrough

Per-process, programmatic enforcement:

```cpp
#include <windows.h>
#include <processthreadsapi.h>

int main(void) {
    PROCESS_MITIGATION_FONT_DISABLE_POLICY p = {0};
    p.DisableNonSystemFonts = 1;            // block fonts outside %windir%\Fonts

    BOOL ok = SetProcessMitigationPolicy(
        ProcessFontDisablePolicy, &p, sizeof(p));

    printf("SetProcessMitigationPolicy=%d gle=%lu\n", ok, GetLastError());
    return 0;
}
// Expected: SetProcessMitigationPolicy=1 gle=0
```

System-wide, Microsoft exposes the same feature as **Untrusted Font Blocking**.
It is a 64-bit `MitigationOptions` QWORD under the Session Manager key:

```
Key:   HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Kernel
Value: MitigationOptions   (REG_QWORD)

  Enable (block + log):   1000000000000
  Disable:                2000000000000
  Audit (log only):       3000000000000
```

!!! warning
    These are hex nibble-fields, not plain numbers — *preserve your existing
    `MitigationOptions` bits*. Microsoft's own example: if the current value is
    `1000`, the enabled value becomes `1000000001000`, not `1000000000000`.
    A reboot is required after editing the registry.

The equivalent Group Policy is **Computer Configuration → Administrative
Templates → System → Mitigation Options → Untrusted Font Blocking**, with the
three states *Block untrusted fonts and log events* / *Do not block untrusted
fonts* / *Log events without blocking untrusted fonts*.

Per-app exclusions (when a needed app uses memory fonts) go under Image File
Execution Options:

```
HKLM\Software\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\<App.exe>
  MitigationOptions (REG_QWORD) = 2000000000000   (turn the block off for that app)
```

## Detection

Audit mode (`3000000000000`, or `AuditNonSystemFontLoading` per process) logs
each untrusted-font load without blocking. Inspect:

```
Event Viewer → Applications and Services Logs →
    Microsoft → Windows → Win32k → Operational
Event ID: 260
```

The event records the offending process and, for file-based fonts, the
`FontPath`; memory (embedded) fonts show `FontType: Memory` with no path. Run
audit first to find apps (Office embedded fonts, printer graphics DLLs,
Internet Explorer web fonts) that would break under enforcement.

## Mitigation

This is the mitigation. Its coverage is GDI-specific: modern DirectWrite and
the move of font parsing into a restricted user-mode AppContainer
(`fontdrvhost.exe`) reduce the residual surface further, which is why Microsoft
later de-emphasized the global blocking switch. To bypass, an attacker must get
their font installed into `%windir%\Fonts` (a privileged write) or target a
non-GDI/excluded path.

## References

- [PROCESS_MITIGATION_FONT_DISABLE_POLICY (winnt.h) — Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-process_mitigation_font_disable_policy)
- [The blocking untrusted fonts feature — Microsoft Learn](https://learn.microsoft.com/en-us/troubleshoot/windows-client/shell-experience/feature-to-block-untrusted-fonts)
- [SetProcessMitigationPolicy (processthreadsapi.h) — Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-setprocessmitigationpolicy)
