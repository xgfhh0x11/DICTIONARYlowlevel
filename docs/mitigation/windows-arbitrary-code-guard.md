# Windows Arbitrary Code Guard

> ACG is a Windows process-mitigation policy that enforces a strict W^X invariant: a process can neither allocate new executable memory nor make existing executable pages writable.

## Mechanism

Many memory-corruption exploits, after hijacking control flow, want to run
attacker-supplied native code. Without W^X they can `VirtualAlloc` an
`RWX` page and jump to it, or `VirtualProtect` an existing image page to
`PAGE_EXECUTE_READWRITE` and patch it. Arbitrary Code Guard (ACG), exposed as the
`ProcessDynamicCodePolicy`, removes both primitives at the memory-manager level.

!!! note "Why it works"
    ACG enforces write-XOR-execute (W^X) on the *entire* process:
    > it is no longer possible to use `VirtualAlloc` to create a new
    > `PAGE_EXECUTE_READWRITE` code page

    and
    > it is no longer possible to use `VirtualProtect` to make an image code page
    > become `PAGE_EXECUTE_READWRITE`.

    The invariant is that executable pages are immutable and new executable pages
    cannot appear at runtime, so "a process can only directly map signed code pages
    into memory." An attacker who has corrupted memory still cannot introduce or
    rewrite native code in-process; combined with Code Integrity Guard
    (which controls *which* images may map), this confines execution to code that
    was signed and loaded up front.

## Walkthrough

ACG is set via `SetProcessMitigationPolicy` with the
`PROCESS_MITIGATION_DYNAMIC_CODE_POLICY` structure:

```cpp
PROCESS_MITIGATION_DYNAMIC_CODE_POLICY policy = { 0 };
policy.ProhibitDynamicCode = 1;          // enable ACG / W^X

if (!SetProcessMitigationPolicy(ProcessDynamicCodePolicy,
                                &policy, sizeof(policy))) {
    // GetLastError() -> diagnose
}
```

Documented flags of `PROCESS_MITIGATION_DYNAMIC_CODE_POLICY`:

```text
ProhibitDynamicCode       Set (0x1) to prevent the process from generating
                          dynamic code or modifying existing executable code.
AllowThreadOptOut         Set (0x1) to allow threads to opt out via
                          SetThreadInformation(ThreadDynamicCodePolicy).
                          (Weakens security; not for strong guarantees.)
AllowRemoteDowngrade      Set (0x1) to allow non-AppContainer processes to
                          modify/relax the calling process's dynamic-code settings.
AuditProhibitDynamicCode  Audit-only variant (log instead of block).
```

It can also be applied at process creation through the attribute list
(`UpdateProcThreadAttribute` with `PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY`), and
is surfaced in Exploit Protection / Windows Defender policy UI.

??? example "Effect once ProhibitDynamicCode is set"
    - `VirtualAlloc(..., PAGE_EXECUTE_READWRITE)` for new code: blocked.
    - `VirtualProtect` of an image page to `PAGE_EXECUTE_READWRITE`: blocked.
    - JIT engines that emit native code in-process stop working unless redesigned
      to emit code out-of-process (see below).

!!! warning "JIT incompatibility"
    ACG is fundamentally incompatible with in-process JIT compilation. Microsoft
    Edge resolved this by moving the Chakra JIT into a separate, sandboxed process:
    > we moved the JIT functionality of Chakra into a separate process that runs in
    > its own isolated sandbox

    so "the content process itself is never allowed to directly map or modify its
    own JIT code pages." The JIT process compiles bytecode and maps the resulting
    pages into the content process.

## Mitigation

What ACG stops (from an attacker's view) and residual risk:

- **Stops:** in-process native shellcode injection, RWX allocation, and patching
  of existing code after a memory-corruption primitive is obtained.
- **Does not stop on its own:**
  - **Out-of-process / cross-process abuse** — if a less-protected helper
    (e.g. the JIT process) can be compromised, or another process can write
    executable memory into the target, the W^X invariant can be circumvented.
  - **Data-only / code-reuse attacks** — ROP/JOP and pure data-oriented
    programming need no new code, so they are unaffected by ACG. Pair ACG with
    [windows-control-flow-guard](windows-control-flow-guard.md),
    [windows-extended-flow-guard](windows-extended-flow-guard.md), and hardware
    [intel-cet-shadow-stack](intel-cet-shadow-stack.md) to constrain control flow.
  - **Loading attacker code as a signed image** — ACG governs dynamic code, not
    which images load; that gap is closed by Code Integrity Guard
    ([windows-code-integrity-guard](windows-code-integrity-guard.md)).
- `AllowThreadOptOut` and `AllowRemoteDowngrade` deliberately weaken the guarantee
  and should be avoided when strong protection is required.

## References

- Microsoft Learn, "PROCESS_MITIGATION_DYNAMIC_CODE_POLICY (winnt.h)" — https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-process_mitigation_dynamic_code_policy
- Microsoft Edge Blog, "Mitigating arbitrary native code execution in Microsoft Edge" — https://blogs.windows.com/msedgedev/2017/02/23/mitigating-arbitrary-native-code-execution/
- Microsoft Learn, "Exploit protection reference" — https://learn.microsoft.com/en-us/defender-endpoint/exploit-protection-reference
