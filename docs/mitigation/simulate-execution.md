# Simulate execution (SimExec)

> An EMET-lineage ROP mitigation that emulates a sensitive API's return to confirm it lands on a legitimate caller rather than a ROP `ret` gadget.

## Mechanism

!!! note "Invariant"
    A legitimate call into a sensitive API is reached by a real `CALL` instruction whose return address points just past that `CALL`. A return-oriented chain instead reaches the API by popping a crafted address off a pivoted stack and executing `ret`, so the "return site" is an arbitrary gadget, not the instruction following a matching `CALL`. SimExec enforces the invariant *return-site ⇒ preceded-by-matching-CALL* by emulating forward from the would-be return address.

Per Microsoft's exploit-protection reference, Simulate execution (SimExec) is a mitigation **for 32-bit applications only**. It "helps validate that calls to sensitive APIs return to legitimate caller functions. It does this by intercepting calls into sensitive APIs, and then simulating the execution of those APIs by walking through the encoded assembly language instructions looking for the RET instruction, which should return to the caller. It then inspects that function and walks backwards in memory to find the preceding CALL instruction to determine whether the function and CALL instruction match, and that the RET hasn't been intercepted."

This is the heavier sibling of [Validate API invocation (CallerCheck)](validate-api-invocation.md): rather than only disassembling backward from the return address, SimExec *emulates* the API body forward to the `RET` and then validates the caller, which catches gadget chains that defeat the simpler caller heuristic.

## Walkthrough

!!! warning "Conceptual only"
    The steps below are a defender's mental model from Microsoft's public description — not an implementation or a bypass recipe.

Logical flow when an instrumented API (e.g. a `VirtualProtect`/`VirtualAlloc` family or `LoadLibrary*` call) is entered:

1. The mitigation hooks the sensitive API entry. The intercepted set includes memory and process/thread primitives commonly chained by exploits — for example `VirtualAlloc`, `VirtualProtect`, `NtProtectVirtualMemory`, `LoadLibraryW`, `LdrLoadDll`, `CreateProcessW`, `CreateRemoteThread`, `WriteProcessMemory`, `MapViewOfFile`, and `WinExec`.
2. It simulates ("walks through the encoded assembly language instructions") the API forward to find the `RET` that returns to the caller.
3. From that return target it walks backward in memory to locate the preceding `CALL` and checks that the call target matches the API actually invoked, and that the `RET` was not intercepted/redirected.
4. "If a ROP gadget is detected, the process is terminated."

??? example "Representative configuration fragment"
    Microsoft exposes the per-app override in the exploit-protection XML and via PowerShell. The XML attribute is `OverrideEnableRopSimExec`; the PowerShell cmdlet keyword is `EnableRopSimExec`:

    ```powershell
    Set-ProcessMitigation -Name target.exe -Enable EnableRopSimExec
    ```

    SimExec is **app-level only** and has **no audit via PowerShell cmdlet** (audit mode is exposed in the Windows Security UI). It is **incompatible with [Arbitrary Code Guard](arbitrary-code-guard.md) (ACG)**.

## Detection

- **Verify it is enabled.** `Get-ProcessMitigation -Name <app>.exe` reports the per-process ROP mitigation state; a value of `NOTSET` means the system-level/default applies. Confirm `EnableRopSimExec` is on for the intended 32-bit processes.
- **Block/audit telemetry.** Exploit-protection ROP detections surface in the Windows Event Log under the **Security-Mitigations** channels (Kernel-Mode and User-Mode) and in Microsoft Defender for Endpoint Advanced Hunting. A SimExec termination appears as an exploit-protection mitigation event followed by abnormal process exit.
- **Bypass attempts look like:** repeated mitigation events on a browser/Office/PDF host process; crashes immediately after reaching `VirtualProtect`/`VirtualAlloc`/`LdrLoadDll`; or attempts to disable the mitigation via the override attributes. Because SimExec is 32-bit-only, a shift of an exploited workload to a 64-bit process is itself an evasion signal worth alerting on.

## Mitigation

- SimExec is itself a mitigation. To harden, enable it for 32-bit attack-surface apps (legacy browsers, Office, PDF readers, plug-in hosts) using the Windows Security **Exploit protection** UI or `Set-ProcessMitigation`, and deploy the exported XML via Group Policy/MDM across the fleet.
- **Known caveats / bypass surface:**
    - Applies only to 32-bit (x86) processes; 64-bit code is not protected by this mitigation.
    - It guards a fixed, enumerated API set; ROP that achieves its objective without calling an instrumented API is out of scope.
    - "Applications that perform API interception, particularly security software, can cause compatibility problems with this mitigation," so test with audit mode first.
    - Incompatible with ACG — choose per-process which protection applies.
- Treat SimExec as defense-in-depth alongside hardware control-flow integrity ([Intel CET shadow stack](intel-cet-shadow-stack.md) / [Windows hardware-enforced stack protection](windows-hardware-enforced-stack-protection.md)) and [Control Flow Guard](control-flow-guard.md), which address ROP/JOP more comprehensively on modern 64-bit code.

## References

- [Exploit protection reference — Simulate execution (SimExec) — Microsoft Learn](https://learn.microsoft.com/en-us/defender-endpoint/exploit-protection-reference)
- [Customize exploit protection (PowerShell cmdlets / EnableRopSimExec) — Microsoft Learn](https://learn.microsoft.com/en-us/defender-endpoint/customize-exploit-protection)
- [Moving Beyond EMET II – Windows Defender Exploit Guard — Microsoft Security Response Center](https://msrc.microsoft.com/blog/2017/08/moving-beyond-emet-ii-windows-defender-exploit-guard/)
