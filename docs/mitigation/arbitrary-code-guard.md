# Arbitrary Code Guard (ACG)

> A process mitigation that makes code pages immutable: existing executable memory cannot be made writable, and new unsigned executable memory cannot be created.

## Mechanism

!!! note
    Arbitrary Code Guard (ACG, internally `ProcessDynamicCodePolicy`) enforces a
    single invariant for a protected process: **code pages are immutable, and no
    new dynamic code may appear.** Concretely the kernel guarantees that

    - existing code pages can never transition to a writable protection
      (`PAGE_EXECUTE_READWRITE` / `PAGE_READWRITE` on an image section), and
    - new executable pages that are not backed by a signed image cannot be
      allocated or marked executable.

    The security goal is to break the final stage of a memory-corruption exploit.
    Even after an attacker hijacks control flow, classic shellcode needs a
    writable+executable region (allocate RWX, copy shellcode, jump) or needs to
    overwrite an existing code page. ACG removes both options at the W^X layer:
    the W (write) and X (execute) permissions can never coexist for attacker
    data, so an exploit is reduced to reusing already-signed code (ROP/JOP),
    which ACG does not by itself stop but which other mitigations such as
    [Control Flow Guard](control-flow-guard.md) and
    [Code Integrity Guard](code-integrity-guard.md) target.

The policy is described by `PROCESS_MITIGATION_DYNAMIC_CODE_POLICY` (`winnt.h`):

```c
typedef struct _PROCESS_MITIGATION_DYNAMIC_CODE_POLICY {
  union {
    DWORD Flags;
    struct {
      DWORD ProhibitDynamicCode      : 1;  // 0x1: code pages immutable, no new dynamic code
      DWORD AllowThreadOptOut        : 1;  // 0x1: threads may opt out via ThreadDynamicCodePolicy
      DWORD AllowRemoteDowngrade     : 1;  // 0x1: non-AppContainer process may relax the policy
      DWORD AuditProhibitDynamicCode : 1;  // log-only mode (audit, do not block)
      DWORD ReservedFlags            : 28;
    } DUMMYSTRUCTNAME;
  } DUMMYUNIONNAME;
} PROCESS_MITIGATION_DYNAMIC_CODE_POLICY;
```

`ProhibitDynamicCode` is the enforcing bit. `AllowThreadOptOut` lets specific
threads relax the policy via `SetThreadInformation(..., ThreadDynamicCodePolicy, ...)`
— Microsoft explicitly warns this combination is **not** a strong-security
configuration; it exists only to ease incremental adoption (e.g. a JIT thread).

## Walkthrough

Enable ACG on the current process with `SetProcessMitigationPolicy` and the
`ProcessDynamicCodePolicy` policy ID:

```c
#include <windows.h>
#include <stdio.h>

int main(void) {
    PROCESS_MITIGATION_DYNAMIC_CODE_POLICY dcp = {0};
    dcp.ProhibitDynamicCode = 1;

    if (!SetProcessMitigationPolicy(ProcessDynamicCodePolicy, &dcp, sizeof(dcp))) {
        printf("SetProcessMitigationPolicy failed: %lu\n", GetLastError());
        return 1;
    }
    printf("ACG enabled. Attempting to allocate RWX...\n");

    // Classic shellcode staging: allocate RWX memory.
    void *p = VirtualAlloc(NULL, 0x1000,
                           MEM_COMMIT | MEM_RESERVE,
                           PAGE_EXECUTE_READWRITE);
    if (!p) {
        printf("VirtualAlloc(PAGE_EXECUTE_READWRITE) blocked: %lu\n",
               GetLastError());
    } else {
        printf("RWX allocation succeeded at %p (ACG not enforcing!)\n", p);
    }
    return 0;
}
```

Expected output once ACG is active — the dynamic-code allocation is refused:

```
ACG enabled. Attempting to allocate RWX...
VirtualAlloc(PAGE_EXECUTE_READWRITE) blocked: 1655
```

`GetLastError()` returns `ERROR_DYNAMIC_CODE_BLOCKED` (1655). The same blocking
applies to `VirtualProtect` trying to turn an existing image code page into
`PAGE_EXECUTE_READWRITE`, and to `VirtualAllocEx`/`VirtualProtectEx` issued by a
remote process against an ACG-protected target.

ACG can also be applied without modifying the binary, via the process-creation
attribute `PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY` with
`PROCESS_CREATION_MITIGATION_POLICY_PROHIBIT_DYNAMIC_CODE_ALWAYS_ON`, or as an
opt-in image-load flag. Microsoft Edge content (renderer) processes are the
canonical real-world deployment.

!!! warning
    ACG only constrains code that runs *inside* the protected process. A remote
    process with `WriteProcessMemory` rights can still stage code into a region
    that is later marked executable **if** `AllowRemoteDowngrade` is set, or
    inject into a non-ACG process. ACG is a layer, not a standalone boundary —
    it is meant to compose with CFG, CIG and sandboxing, not replace them.

## Detection

ACG enforcement and audit events surface in the Windows Event Log under
**Microsoft-Windows-Security-Mitigations** (Kernel Mode / User Mode channels).
Running ACG in audit mode (`AuditProhibitDynamicCode = 1`) logs would-be
violations without blocking, which lets defenders measure compatibility before
flipping to enforcement. `Get-ProcessMitigation -Name <exe>` reports the
`DynamicCode` / `ProhibitDynamicCode` state for a process or image.

## Mitigation

From an attacker's perspective ACG is bypassed not by defeating the immutability
invariant but by avoiding dynamic code entirely: pure ROP/JOP chains that reuse
signed code, or by targeting an opted-out thread (`AllowThreadOptOut`). This is
why ACG is paired with Control Flow Guard and Code Integrity Guard so that
reused-code paths are also constrained.

## References

- [PROCESS_MITIGATION_DYNAMIC_CODE_POLICY (winnt.h) — Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-process_mitigation_dynamic_code_policy)
- [ProcessDynamicCodePolicy: Arbitrary Code Guard (ACG) — ired.team](https://www.ired.team/offensive-security/defense-evasion/acg-arbitrary-code-guard-processdynamiccodepolicy)
