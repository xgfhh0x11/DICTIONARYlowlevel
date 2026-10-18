# Windows Code Integrity Guard

> CIG is a Windows process-mitigation policy that lets only properly signed images (Microsoft / Windows Store / WHQL) load into a process, blocking attacker DLLs at map time.

## Mechanism

A common post-exploitation step is to get a malicious DLL loaded into a target
process (DLL hijacking, planting, or injection). Code Integrity Guard (CIG),
exposed through the binary-signature policy, makes the Windows memory manager
verify the signature of every image as it is mapped and reject anything not signed
by an allowed authority.

!!! note "Why it works"
    CIG is enforced in the kernel memory manager during image mapping:
    > the kernel will fail attempts to load a DLL that is not properly signed

    where "properly signed" means Microsoft, Windows Store, or WHQL-signed,
    depending on the policy bits chosen. The invariant is that **only images
    carrying an approved digital signature may be mapped executable into the
    process**, so an attacker cannot get unsigned native code to load — even if
    they control a path that calls `LoadLibrary` or place a DLL next to the
    executable. CIG complements Arbitrary Code Guard: CIG controls *which images*
    may load, ACG controls *dynamic* (runtime-generated) code.

## Walkthrough

CIG is configured via `SetProcessMitigationPolicy` (or at process creation) using
`PROCESS_MITIGATION_BINARY_SIGNATURE_POLICY`:

```cpp
PROCESS_MITIGATION_BINARY_SIGNATURE_POLICY policy = { 0 };
policy.MicrosoftSignedOnly = 1;          // only Microsoft-signed images may load

if (!SetProcessMitigationPolicy(ProcessSignaturePolicy,
                                &policy, sizeof(policy))) {
    // GetLastError() -> diagnose
}
```

Documented flags of `PROCESS_MITIGATION_BINARY_SIGNATURE_POLICY`:

```text
MicrosoftSignedOnly       Set (0x1) to prevent loading images not signed by
                          Microsoft.
StoreSignedOnly           Set (0x1) to prevent loading images not signed by the
                          Windows Store.
MitigationOptIn           Set (0x1) to prevent loading images not signed by
                          Microsoft, the Windows Store, and WHQL.
AuditMicrosoftSignedOnly  Audit-only variant (log, do not block).
AuditStoreSignedOnly      Audit-only variant (log, do not block).
```

??? example "Applying CIG before the process starts"
    The Edge team notes CIG can be enabled at process creation time (so it is in
    force before the first DLL loads) and combined with preventing child-process
    creation. Setting the policy through the process attribute list
    (`PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY` /
    `PROCESS_CREATION_MITIGATION_POLICY_BLOCK_NON_MICROSOFT_BINARIES_*`) avoids the
    window where an unsigned DLL could load during early init.

!!! warning "Use the audit flags first"
    Enabling `MicrosoftSignedOnly` in a process that depends on third-party
    plugins/DLLs will break those loads. Roll out with `AuditMicrosoftSignedOnly`
    to log what *would* be blocked before enforcing.

## Detection

- The audit flags emit events for images that would be blocked, surfaced in the
  Exploit Protection / Microsoft Defender event channels — useful to inventory
  unsigned dependencies before enforcement.

## Mitigation

What CIG stops and residual risk:

- **Stops:** loading unsigned attacker DLLs (planting, search-order hijack,
  classic injection that maps an unsigned image).
- **Does not stop on its own:**
  - **Signed-but-vulnerable / "bring your own" signed DLLs** — a legitimately
    Microsoft/WHQL-signed binary with an exploitable flaw can still be loaded and
    abused; CIG checks the signature, not the safety, of the image. Researchers
    have demonstrated bypasses that abuse the signature trust model.
  - **Dynamic / runtime-generated code** — CIG does not constrain in-process JIT
    or RWX allocation; that is the job of Arbitrary Code Guard
    ([windows-arbitrary-code-guard](windows-arbitrary-code-guard.md)). CIG and ACG
    are intended to be deployed together.
  - **Code-reuse (ROP/JOP)** — needs no new image; constrain with
    [windows-control-flow-guard](windows-control-flow-guard.md) and
    [intel-cet-shadow-stack](intel-cet-shadow-stack.md).
- Related kernel-mode signing enforcement:
  [module-signature-enforcement](module-signature-enforcement.md) (driver signing)
  applies the same "only signed code" principle to kernel modules.

## References

- Microsoft Learn, "PROCESS_MITIGATION_BINARY_SIGNATURE_POLICY (winnt.h)" — https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-process_mitigation_binary_signature_policy
- Microsoft Edge Blog, "Mitigating arbitrary native code execution in Microsoft Edge" — https://blogs.windows.com/msedgedev/2017/02/23/mitigating-arbitrary-native-code-execution/
- Microsoft Learn, "Exploit protection reference" — https://learn.microsoft.com/en-us/defender-endpoint/exploit-protection-reference
