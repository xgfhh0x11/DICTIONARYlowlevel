# Import Address Filtering (IAF)

> IAF guards a process's Import Address Table entries for sensitive APIs so that shellcode/ROP cannot reliably resolve or hijack them through the IAT.

## Mechanism

!!! note "Security invariant"
    Calls into a set of security-critical Windows APIs must originate from legitimate, validated code paths — not from shellcode walking the Import Address Table (IAT) or from code that rewrote an IAT entry to redirect a sensitive call. IAF enforces a check at the moment those protected APIs are reached.

Many exploitation payloads do not have their own imports; they locate Windows APIs at runtime, frequently by parsing a loaded module's IAT or by abusing resolution helpers like `GetProcAddress`/`LdrGetProcedureAddress`. Separately, an attacker who can write into a module's IAT can redirect a sensitive call (e.g., to a loader or process-creation API) to attacker code. IAF, originally an EMET mitigation (`emet.md`) and now part of Windows Exploit Protection, targets both behaviors.

Implementation is guard-page based: the memory pages backing the protected APIs are marked `PAGE_GUARD`. Any access to them raises a `STATUS_GUARD_PAGE_VIOLATION`. The mitigation's handler inspects the faulting instruction/context and, if it does not pass validation (e.g., the access pattern looks like IAT-walking shellcode rather than a normal call), the process is terminated. It is a close cousin of Export Address Filtering (`export-address-filtering.md`), which applies the same guard-page idea to the export tables of `ntdll`/`kernel32`.

## Walkthrough

!!! note "Conceptual operation"
    - Exploit Protection enables IAF for a process; the protected API pages receive `PAGE_GUARD`.
    - When code touches one of those pages, the CPU faults with `STATUS_GUARD_PAGE_VIOLATION`.
    - The IAF handler validates the originating instruction/caller. A legitimate compiled call passes and execution continues (the guard is re-armed); shellcode that is scanning or dereferencing the IAT to resolve the API fails validation.
    - On failed validation the process is terminated, denying the payload its API resolution.

Protected APIs publicly documented for IAF include `GetProcAddress`, `GetProcAddressForCaller`, `LoadLibraryA/W`, `LoadLibraryExA/W`, and `LdrGetProcedureAddress` — exactly the primitives payloads use to bootstrap further capability.

!!! warning "Known bypass classes"
    IAF, like EAF/EAF+, is a heuristic chokepoint, not a structural guarantee. Public research showed EMET-era filters can be evaded by: resolving APIs **without touching guarded pages** (precomputing addresses, using non-guarded equivalents, or hashing-based lookups that avoid the watched entries), single-stepping/clearing the guard, or operating from contexts the validator does not inspect. IAF raises the bar for commodity shellcode and exploit kits; it is not a primary control for a sophisticated, IAF-aware attacker.

## Detection

- Verify IAF is applied to a process: `Get-ProcessMitigation -Name <app.exe>` and inspect the import-filtering setting; system-wide policy via `Get-ProcessMitigation -System`.
- Process terminations attributable to Exploit Protection appear in the **Microsoft-Windows-Security-Mitigations** operational event log (and in Defender for Endpoint exploit-protection events). Alert on repeated mitigation-triggered terminations of a given image.
- EDR telemetry: flag processes performing dense IAT/PEB module-list walking or large numbers of `GetProcAddress`/`LdrGetProcedureAddress` resolutions shortly after a memory-protection change — a pattern IAF is designed to catch.

## Mitigation

- Enable IAF per-application (it is not safe as a blanket default for all processes — apply to targeted, higher-risk apps such as browsers, readers, and Office) via Windows Security > App & browser control > Exploit protection > Program settings, or with `Set-ProcessMitigation -Name <app.exe> -Enable ImportAddressFilter`. It can also be deployed by Exploit Protection XML pushed through Intune/Group Policy.
- Test for compatibility first: JIT engines, instrumentation, and some packers legitimately touch these pages and may be terminated; validate before enterprise rollout.
- Layer IAF with the broader exploit-mitigation stack rather than relying on it alone: `data-execution-prevention.md`, `control-flow-guard.md`, `export-address-filtering.md`, and `force-randomization-for-images.md` (mandatory ASLR). IAF's value is denying the *API-resolution* step of a payload, complementing controls that target the *control-flow-hijack* step.

## References

- [Microsoft Learn: Exploit protection reference (Import address filtering (IAF))](https://learn.microsoft.com/en-us/defender-endpoint/exploit-protection-reference)
- [The Windows Security Journey — IAF (Import Address Filtering), Shlomi Boutnaru](https://medium.com/@boutnaru/the-windows-security-journey-iaf-import-address-filtering-164b4ef73798)
- [Inside Import Address Filtering (yar-eb / big5-sec)](https://big5-sec.github.io/posts/inside-import-address-filtering/)
