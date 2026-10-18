# SEHOP

> Structured Exception Handler Overwrite Protection — a Windows mitigation that validates the integrity of a thread's SEH chain at exception dispatch, defeating the classic SEH-overwrite exploitation technique.

## Mechanism

!!! note
    On 32-bit Windows, structured exception handling uses a linked list of
    `EXCEPTION_REGISTRATION_RECORD` structures on the stack. Each record holds a
    `Next` pointer (to the prior record) and a `Handler` pointer (the callback).
    The thread's head is at `fs:[0]`. A classic stack overflow can clobber an
    on-stack registration record, overwriting `Handler` so that when an exception
    fires, the dispatcher calls attacker-controlled code — the **SEH overwrite**
    technique. This sidesteps stack cookies, because the exception can be
    triggered before the cookie is checked on return.

    SEHOP defends the *structural invariant* of the chain rather than any single
    handler. At thread start it inserts a known **symbolic terminator record**
    whose handler is `ntdll!FinalExceptionHandler`, registered by
    `ntdll!RtlInitializeExceptionChain`. Because new records are always pushed at
    the *head* of the list, this terminator is guaranteed to be the *tail*. When
    an exception is dispatched, `ntdll!RtlDispatchException` **walks the entire
    chain** and verifies it (a) is well-formed (records are stack-aligned,
    in-bounds, monotonically ordered) and (b) terminates at that exact symbolic
    record. An SEH overwrite breaks the walk — the corrupted `Next` no longer
    reaches `FinalExceptionHandler` — so the dispatcher detects corruption and
    terminates the process instead of calling the hijacked handler.

    The boundary preserved: control-flow integrity of the exception-dispatch path.
    Unlike [`safeseh`](safeseh.md) (a compile-time allow-list of valid handlers),
    SEHOP is a **runtime, module-agnostic** check that protects even binaries not
    built with `/SAFESEH`.

## Walkthrough

High-level, from Microsoft's public MSRC writeup and documentation:

- **Step 1 — seed the terminator.** As a thread enters user mode,
  `RtlInitializeExceptionChain` registers `FinalExceptionHandler` as a symbolic
  tail record. Since records insert at the head, it stays last.
- **Step 2 — validate at dispatch.** On an exception,
  `RtlDispatchException` traverses `fs:[0]` → `Next` → `Next` …, checking each
  record is on the current thread stack, properly aligned, increasing in address,
  and that the walk ends precisely at the `FinalExceptionHandler` record.
- **Result.** A clobbered `Handler`/`Next` (the SEH-overwrite primitive) makes
  the chain fail validation, so the would-be hijacked handler is never invoked.

??? example "Known limitations / bypasses (defensive awareness)"
    SEHOP is not absolute. It is **x86-centric** (x64 uses table-based exception
    handling that is not chain-walked the same way). Published research shows
    bypasses where an attacker forges a *valid-looking* chain that still ends in a
    legitimate `FinalExceptionHandler` record, or pivots away from SEH entirely
    (e.g. ROP without triggering an exception). SEHOP is therefore one layer among
    [`safeseh`](safeseh.md), [`gs-stack-cookie`](gs-stack-cookie.md),
    [`data-execution-prevention`](data-execution-prevention.md),
    [`address-space-layout-randomization`](address-space-layout-randomization.md),
    and [`control-flow-guard`](control-flow-guard.md).

## Detection

- **Crash telemetry:** SEHOP violations terminate the process; look for
  WER/`Application Error` events and crash dumps whose fault is in
  `RtlDispatchException` / exception-chain validation, especially repeating on a
  network-facing service (a hallmark of an attempted SEH-overwrite).
- **Policy state auditing:** confirm SEHOP is actually enabled (registry or
  Exploit Protection / Windows Defender Exploit Guard reporting), since it is off
  by default on some client SKUs.
- **EDR exploit-guard events:** modern Windows surfaces exploit-protection
  mitigation events when a process is killed by an SEH-validation failure.

## Mitigation

SEHOP *is* a mitigation; the action is to **enable and keep it enabled**.

- **System-wide:** set
  `HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\kernel\DisableExceptionChainValidation`
  to `0` (DWORD) to enable; `1` disables. Enabled by default on Windows Server
  SKUs; historically off by default on client Windows (Vista/7).
- **Per-process:** enable "Validate exception chains (SEHOP)" via Windows
  Security → App & browser control → Exploit protection (the successor to EMET),
  per-application or system default.
- **Compatibility:** Microsoft notes some legacy software (e.g. older Cygwin,
  Skype, Armadillo-protected apps) may misbehave with SEHOP on; test before broad
  rollout.
- **Defense in depth:** combine with `/SAFESEH`, `/GS` stack cookies, DEP, ASLR,
  and CFG so that defeating one mitigation does not yield reliable code execution.

## References

- [Preventing the Exploitation of SEH Overwrites with SEHOP — Microsoft MSRC blog](https://msrc.microsoft.com/blog/2009/02/preventing-the-exploitation-of-structured-exception-handler-seh-overwrites-with-sehop/)
- [How to enable Structured Exception Handling Overwrite Protection (SEHOP) — Microsoft Support](https://support.microsoft.com/en-us/topic/how-to-enable-structured-exception-handling-overwrite-protection-sehop-in-windows-operating-systems-8d4595f7-827f-72ee-8c34-fa8e0fe7b915)
