# Code Integrity Guard (CIG)

> CIG forces a process to load only Microsoft-signed images, blocking unsigned/attacker-supplied DLLs at the memory-manager map step.

## Mechanism

!!! note "Bug class / invariant"
    Many exploits, after gaining code execution, want to **load attacker code as a module**
    (a malicious DLL injected or planted on disk). CIG enforces the invariant that
    **every image mapped into the protected process is signed by Microsoft** (optionally
    including WHQL or Microsoft Store signatures). Crucially the check happens in the
    **memory manager**, at the point an image is mapped — not merely at `LoadLibrary`. So
    both legitimate loads and injection attempts that try to map a section are subject to
    the signature gate. An image failing the policy is rejected with
    `STATUS_INVALID_IMAGE_HASH` and never executes.

## Walkthrough

High-level, conceptual (from Microsoft's public documentation):

1. A launcher sets the CIG process-mitigation policy
   (`PROCESS_CREATION_MITIGATION_POLICY_BLOCK_NON_MICROSOFT_BINARIES_*`) via
   `UpdateProcThreadAttribute` before `CreateProcess`, or it is configured under
   Exploit Protection.
2. The new process runs with the policy bit set in its mitigation flags.
3. An attacker who achieves a foothold tries to load a non-Microsoft DLL (planted on disk
   or reflectively mapped).
4. The memory manager validates the image signature during the map; the unsigned image
   fails, returning `STATUS_INVALID_IMAGE_HASH`.
5. The malicious module never maps, denying the "load my code as a module" step.

!!! warning
    CIG raises the bar but is not absolute. Public research (e.g. the "CIGslip" technique)
    showed signature-policy bypasses by abusing already-trusted signed processes, so CIG is
    one layer, not a sole defense.

## Detection

- Image-load failure events / `STATUS_INVALID_IMAGE_HASH` for CIG-enabled processes.
- Microsoft Defender Exploit Protection audit-mode logs ("Code integrity guard" events)
  indicating blocked or would-be-blocked loads.
- EDR: unexpected DLL load attempts (unsigned/third-party) inside hardened processes such
  as browsers; correlate with injection indicators.

## Mitigation

- Enable Code Integrity Guard for high-risk processes (browsers, document viewers)
  via Exploit Protection or the process-creation mitigation policy.
- Pair with [signed-only DLL loading](code-integrity-guard-signed-only-dll-loading.md)
  and [Arbitrary Code Guard](arbitrary-code-guard.md) and
  [Data Execution Prevention](data-execution-prevention.md) so attackers can neither
  generate nor load new code.
- Roll out in audit mode first to find legitimate unsigned dependencies.
- Keep dependent third-party components updated or properly signed.

## References

- [Exploit protection reference — Code integrity guard (Microsoft Learn)](https://learn.microsoft.com/en-us/defender-endpoint/exploit-protection-reference)
- [Mitigating arbitrary native code execution in Microsoft Edge](https://blogs.windows.com/msedgedev/2017/02/23/mitigating-arbitrary-native-code-execution/)
