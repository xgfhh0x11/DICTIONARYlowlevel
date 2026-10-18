# Export Address Filtering (EAF)

> EAF (and EAF+) guard reads of the export tables of key modules (kernel32, ntdll) so shellcode that walks exports to resolve API addresses is detected and blocked.

## Mechanism

!!! note "Bug class / invariant"
    Position-independent shellcode usually has no import table; it **resolves API addresses
    at runtime by parsing the export tables** of loaded modules (walking the PEB to find
    `kernel32.dll`/`ntdll.dll`, then reading their Export Address Table). EAF establishes
    the invariant that **only legitimate code may read those export tables.** It sets
    hardware debug-register/guard-page-style protections on the EAF-monitored export
    directories; when code reads them, a filter checks whether the *reading instruction*
    belongs to a legitimate module. Shellcode executing from a data buffer reading the EAT
    fails the caller check and the process is terminated. **EAF+** extends this with
    additional protected tables, import-address checks, and stack-integrity validations to
    catch more sophisticated resolvers.

## Walkthrough

High-level, conceptual (from Microsoft's public documentation):

1. EAF/EAF+ is enabled for a process (originally via EMET, now via Exploit Protection).
2. The monitored export tables are guarded so reads are intercepted/filtered.
3. An exploit runs shellcode that walks the PEB and reads the kernel32/ntdll EAT to find,
   e.g., `LoadLibrary`/`GetProcAddress`.
4. The EAT read is intercepted; the filter sees the access originates from non-image
   (shellcode) memory and fails the check.
5. The process is terminated before the shellcode resolves and calls APIs.

!!! warning
    EAF is a **heuristic**; researchers have demonstrated bypasses (resolving APIs without
    reading the guarded tables, or from a module-backed context). It is defense-in-depth,
    not a guarantee, and is most useful alongside DEP/ASLR/CFG.

## Detection

- EAF/EAF+ trigger events in EMET/Exploit Protection logs indicate shellcode-style export
  walking — a strong exploitation signal.
- EDR: reads of `ntdll`/`kernel32` export directories from non-image memory regions.

## Mitigation

- Enable EAF/EAF+ via Windows Exploit Protection for high-risk applications.
- Layer with [DEP](data-execution-prevention.md),
  [ASLR](address-space-layout-randomization.md),
  [Control Flow Guard](control-flow-guard.md), and
  [Arbitrary Code Guard](arbitrary-code-guard.md) so shellcode cannot run or resolve APIs.
- Validate in audit mode to avoid breaking legitimate dynamic resolvers.

## References

- [Exploit protection reference — Export address filtering (Microsoft Learn)](https://learn.microsoft.com/en-us/defender-endpoint/exploit-protection-reference)
- [Customize exploit protection (Microsoft Learn)](https://learn.microsoft.com/en-us/defender-endpoint/customize-exploit-protection)
