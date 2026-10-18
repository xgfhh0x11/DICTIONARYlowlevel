# Validate API invocation (CallerCheck)

> An EMET-lineage ROP mitigation that confirms a sensitive API was reached by a real `CALL` from a valid caller, not by a `ret` into the API via a gadget.

## Mechanism

!!! note "Invariant"
    For a legitimate invocation, the return address on the stack points to the instruction immediately following a `CALL` whose target is the API being entered. A return-oriented chain reaches the API by executing `ret` against a controlled stack value, so the supposed caller site is not preceded by a matching `CALL`. CallerCheck enforces *API-entry ⇒ return-address-is-preceded-by-a-CALL-to-this-API*, defeating gadgets that "jump into" the API through `ret`.

Per Microsoft's exploit-protection reference, "Validate API invocation (CallerCheck) is a mitigation for return-oriented programming (ROP) techniques that validates that sensitive APIs were called from a valid caller. This mitigation inspects the passed return address, and then heuristically disassembles backwards to find a call above the return address to determine if the call target matches the parameter passed into the function." Like [SimExec](simulate-execution.md), it is **configurable for 32-bit (x86) applications only**.

CallerCheck is the lighter-weight caller validation; [Simulate execution (SimExec)](simulate-execution.md) extends the same idea by emulating the API body forward to the `RET` before validating the caller.

## Walkthrough

!!! warning "Conceptual only"
    A defender's model from Microsoft's public description — not an implementation or bypass recipe.

1. The mitigation intercepts entry to a sensitive API. The instrumented set covers the usual exploit primitives — e.g. `VirtualAlloc`, `VirtualProtect`, `NtProtectVirtualMemory`, `LoadLibraryW`, `LdrLoadDll`, `CreateProcessW`, `CreateRemoteThread`, `WriteProcessMemory`, `MapViewOfFile`, `WinExec`, and `LdrGetProcedureAddressForCaller`.
2. It reads the return address passed on the stack.
3. It heuristically disassembles **backward** from that return address to find the `CALL` that should precede it.
4. It checks that the discovered `CALL` target matches the API actually being entered (the parameter passed into the function).
5. "If a ROP gadget is detected, the process is terminated."

??? example "Representative configuration fragment"
    The exploit-protection XML override attribute is `OverrideEnableRopCallerCheck`; the PowerShell keyword is `EnableRopCallerCheck`:

    ```powershell
    Set-ProcessMitigation -Name target.exe -Enable EnableRopCallerCheck
    ```

    CallerCheck is **app-level only**, **incompatible with [Arbitrary Code Guard](arbitrary-code-guard.md) (ACG)**, and audit is not available via the PowerShell cmdlet (only in the Windows Security UI).

## Detection

- **Verify it is enabled.** `Get-ProcessMitigation -Name <app>.exe` shows the ROP mitigation state per process; `NOTSET` falls back to the system/default. Confirm `EnableRopCallerCheck` is set on intended 32-bit hosts.
- **Block/audit telemetry.** Detections appear in the Windows Event Log **Security-Mitigations** (User-Mode / Kernel-Mode) channels and in Microsoft Defender for Endpoint Advanced Hunting as exploit-protection mitigation events; a block manifests as the event plus process termination.
- **Bypass attempts look like:** clusters of mitigation events on internet-facing parsers (browser/Office/PDF/plug-in hosts) right as they reach `VirtualProtect`/`LdrLoadDll`; tampering with the override attributes to disable the check; or an exploited workload migrating to a 64-bit process (CallerCheck is 32-bit-only), which evades it entirely.

## Mitigation

- Enable CallerCheck for 32-bit attack-surface applications via the Windows Security **Exploit protection** UI or `Set-ProcessMitigation`, and distribute the exported XML through Group Policy/MDM.
- **Known caveats / bypass surface:**
    - 32-bit (x86) processes only.
    - It is heuristic ("heuristically disassembles backwards"); it validates a fixed enumerated API set, so ROP that avoids those APIs is not caught, and caller-spoofing techniques targeting heuristic caller validation are a documented limitation of EMET-era ROP checks.
    - "Applications that perform API interception, particularly security software, can cause compatibility problems" — validate with audit mode before fleet rollout.
    - Incompatible with ACG.
- Prefer modern, hardware-backed control-flow integrity for comprehensive ROP/JOP coverage on 64-bit code: [Intel CET shadow stack](intel-cet-shadow-stack.md), [Windows hardware-enforced stack protection](windows-hardware-enforced-stack-protection.md), and [Control Flow Guard](control-flow-guard.md). Treat CallerCheck as defense-in-depth for legacy 32-bit surface.

## References

- [Exploit protection reference — Validate API invocation (CallerCheck) — Microsoft Learn](https://learn.microsoft.com/en-us/defender-endpoint/exploit-protection-reference)
- [Customize exploit protection (PowerShell cmdlets / EnableRopCallerCheck) — Microsoft Learn](https://learn.microsoft.com/en-us/defender-endpoint/customize-exploit-protection)
- [Moving Beyond EMET II – Windows Defender Exploit Guard — Microsoft Security Response Center](https://msrc.microsoft.com/blog/2017/08/moving-beyond-emet-ii-windows-defender-exploit-guard/)
