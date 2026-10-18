# Validate exception chains (SEHOP exploit-protection)

> The Exploit-Protection-surfaced form of SEHOP: the exception dispatcher walks the SEH linked list to confirm its integrity and terminal record, defeating SEH-overwrite exploitation.

## Mechanism

!!! note "Invariant"
    Structured Exception Handling stores its handler chain on the stack as a singly linked list, each record holding a pointer to a handler and a pointer to the next record, ending at a known final handler. A stack-overflow exploit that overwrites an SEH record to point at attacker-chosen code breaks one or more structural properties of that list. SEHOP enforces the invariant *the SEH chain is well-formed and terminates at the known final handler* at the moment of exception dispatch — if the chain is corrupt, the handler is never invoked.

Per Microsoft's exploit-protection reference, "Validate exception chains (SEHOP) are a mitigation against the *Structured Exception Handler (SEH) overwrite* exploitation technique." Because the handler list is dynamic it lives on the stack, and "an attacker can use a stack overflow vulnerability to then overwrite the exception handler with a pointer to the code of the attacker's choice." The mitigation "is called by the exception dispatcher, which validates the SEH chain when an exception is invoked." See also the underlying [SEHOP](sehop.md) entry.

## Walkthrough

!!! warning "Conceptual only"
    A defender's model drawn from Microsoft's public description — not an exploit or bypass recipe.

At exception dispatch, the dispatcher verifies that:

1. **All exception chain records are within the stack boundaries.**
2. **All exception records are aligned.**
3. **No exception handler pointers point to the stack.**
4. **There are no backward pointers** (the chain only walks forward).
5. **The exception chain ends at a known final exception handler.**

"If these validations fail, then exception handling is aborted, and the exception won't be handled." An SEH-overwrite payload typically violates one of these — e.g. a handler pointer into the stack, or a chain that no longer reaches the terminal record — and is rejected before the attacker's handler can run.

??? example "Representative configuration fragment"
    SEHOP under Exploit Protection is **system- and app-level** and is **configurable for 32-bit (x86) applications**. The PowerShell keywords are `SEHOP` and `SEHOPTelemetry`:

    ```powershell
    Set-ProcessMitigation -System -Enable SEHOP
    Set-ProcessMitigation -Name target.exe -Enable SEHOP
    ```

    Note: "**Validate exception chains (SEHOP)** has no audit mode."

## Detection

- **Verify it is enabled.** `Get-ProcessMitigation -System` and `Get-ProcessMitigation -Name <app>.exe` report SEHOP state; `NOTSET` at system scope means the installation default applies. Confirm SEHOP is enabled for the intended scope/processes.
- **Telemetry.** SEHOP enforcement aborts exception handling and typically terminates the faulting process; this surfaces in the Windows Event Log **Security-Mitigations** channels and (where Defender for Endpoint is present) in exploit-protection mitigation events. `SEHOPTelemetry` can be enabled to emit telemetry without changing enforcement behavior, useful for measuring impact.
- **Bypass attempts look like:** crashes during exception dispatch on parser/host processes consuming untrusted input; mitigation events tied to malformed SEH chains; or use of techniques that avoid the SEH path entirely (heap/vtable corruption, ROP via a non-SEH primitive) — a shift away from SEH after SEHOP is enforced is itself a signal.

## Mitigation

- SEHOP is the mitigation. Enable it system-wide and/or per-app via the Windows Security **Exploit protection** UI or `Set-ProcessMitigation`, and deploy the exported XML through Group Policy/MDM. (Windows has long enabled SEHOP by default on client/server; the Exploit Protection surface lets you assert and override it.)
- **Known caveats / bypass surface:**
    - Configurable for 32-bit (x86) applications; 64-bit binaries use safe exception handling (SafeSEH / a registered handler table) so SEH-overwrite is structurally far less applicable there.
    - No audit mode — test for compatibility carefully. "Compatibility issues with SEHOP are relatively rare … However, some applications are affected by the subtle changes in timing, which might manifest as a race condition that reveals a latent multi-threading bug in the application."
    - SEHOP only constrains the SEH dispatch path; it does not stop control-flow hijacks that never traverse the exception chain. Combine with [Control Flow Guard](control-flow-guard.md), [GS stack cookie](gs-stack-cookie.md), and hardware stack protection ([Intel CET shadow stack](intel-cet-shadow-stack.md) / [Windows hardware-enforced stack protection](windows-hardware-enforced-stack-protection.md)).

## References

- [Exploit protection reference — Validate exception chains (SEHOP) — Microsoft Learn](https://learn.microsoft.com/en-us/defender-endpoint/exploit-protection-reference)
- [Customize exploit protection (SEHOP / SEHOPTelemetry cmdlets) — Microsoft Learn](https://learn.microsoft.com/en-us/defender-endpoint/customize-exploit-protection)
- [Structured Exception Handling — Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/debug/structured-exception-handling)
