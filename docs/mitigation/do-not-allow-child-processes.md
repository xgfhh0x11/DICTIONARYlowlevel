# Do not allow child processes

> A process-mitigation policy that prevents a process from creating child processes, denying attackers the common "spawn a shell/LOLBin" step after code execution.

## Mechanism

!!! note "Bug class / invariant"
    A frequent post-exploitation step is to **spawn a new process** — a command shell, a
    living-off-the-land binary, or a payload downloader. This mitigation enforces the
    invariant that **a designated process may never create child processes.** When the
    `PROCESS_CREATION_MITIGATION_POLICY2_BLOCK_NON_CET_BINARIES`-style child-process
    restriction (`PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY` with
    `PROCESS_CREATION_CHILD_PROCESS_RESTRICTED`) is set, any attempt by the process to
    `CreateProcess` is blocked by the kernel. An attacker who gains code execution inside,
    say, a document viewer cannot launch `cmd.exe`/`powershell.exe` to continue the chain.

## Walkthrough

High-level, conceptual (from Microsoft's public documentation):

1. A host application (e.g. Office app, browser) is launched, or relaunches itself, with the
   child-process restriction policy set.
2. The process runs and handles untrusted content.
3. An exploit achieves code execution in the process and tries to spawn a shell or LOLBin.
4. The kernel denies the process-creation request because of the restriction policy.
5. The "spawn payload/shell" step fails, breaking common exploitation and
   malicious-macro chains.

!!! warning
    Some legitimate workflows create child processes; apply per-app after validation.
    Determined attackers may pivot via injection into another process or non-spawn
    techniques, so pair with injection-blocking mitigations.

## Detection

- Audit-mode events for blocked child-process creation (Exploit Protection / process
  mitigation telemetry) — a flagged block in a content-handling app is a strong exploit signal.
- EDR: a document viewer/browser attempting to start `cmd`/`powershell`/script hosts.

## Mitigation

- Enable the child-process restriction for high-risk content-handling apps via Exploit
  Protection or the process-creation attribute.
- Combine with [Disable Win32k system calls](disable-win32k-system-calls.md),
  [Code Integrity Guard](code-integrity-guard.md),
  [Arbitrary Code Guard](arbitrary-code-guard.md), and
  [Attack Surface Reduction](attack-surface-reduction.md) rules.
- Validate in audit mode to avoid breaking legitimate child-process use.

## References

- [UpdateProcThreadAttribute — child process policy (Microsoft Learn)](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-updateprocthreadattribute)
- [Exploit protection reference (Microsoft Learn)](https://learn.microsoft.com/en-us/defender-endpoint/exploit-protection-reference)
