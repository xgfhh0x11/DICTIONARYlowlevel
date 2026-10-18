# Disable Win32k system calls

> A process-mitigation policy that blocks a process from issuing win32k.sys syscalls, removing a large, historically bug-rich kernel attack surface from sandboxed processes.

## Mechanism

!!! note "Bug class / invariant"
    `win32k.sys` (the GUI/window-manager kernel component) has been one of the most
    prolific sources of Windows kernel LPE bugs. The invariant this mitigation establishes:
    **a process that does not need GUI services should not be able to reach the win32k
    syscall surface at all.** With the Win32k system-call disable policy
    (`PROCESS_CREATION_MITIGATION_POLICY_WIN32K_SYSTEM_CALL_DISABLE_ALWAYS_ON`), the kernel
    rejects win32k syscalls from that process. A renderer/sandbox that is later compromised
    therefore cannot pivot through a win32k vulnerability to escalate, because the syscalls
    it would use to trigger the bug are blocked before dispatch.

## Walkthrough

High-level, conceptual (from Microsoft's public documentation):

1. A sandboxed process (e.g. a browser renderer) is launched with the Win32k system-call
   disable policy via `UpdateProcThreadAttribute`.
2. The process runs without access to GUI syscalls (it must not need USER/GDI services).
3. An attacker compromises the renderer and tries to exploit a known win32k kernel LPE.
4. The win32k syscall the exploit needs is rejected by the kernel for this process.
5. The sandbox-to-kernel escalation path via win32k is closed; the attacker must find a
   non-win32k surface.

!!! warning
    Only applicable to processes that genuinely don't need GUI APIs. It removes a surface
    rather than fixing individual bugs; non-win32k kernel surfaces remain.

## Detection

- Audit-mode events for blocked win32k calls (Exploit Protection / process-mitigation
  audit telemetry) reveal code unexpectedly attempting GUI syscalls inside a sandbox.
- EDR: a normally headless/sandboxed process attempting USER/GDI operations is anomalous.

## Mitigation

- Apply the Win32k system-call disable policy to sandboxed, non-GUI processes (browsers
  already do this for renderers).
- Combine with [Do not allow child processes](do-not-allow-child-processes.md),
  [Code Integrity Guard](code-integrity-guard.md), and
  [Arbitrary Code Guard](arbitrary-code-guard.md) for a strong sandbox.
- Validate in audit mode first to confirm no required GUI dependency.

## References

- [Process Mitigation Policy — Win32k system call disable (Microsoft Learn)](https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-process_mitigation_system_call_disable_policy)
- [Exploit protection reference (Microsoft Learn)](https://learn.microsoft.com/en-us/defender-endpoint/exploit-protection-reference)
