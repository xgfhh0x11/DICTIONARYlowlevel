# Code Integrity Guard / signed-only DLL loading

> The signature-policy facet of CIG: a process can require Microsoft-signed-only (optionally Store-signed) DLLs, blocking unsigned module loads.

## Mechanism

!!! note "Bug class / invariant"
    This entry focuses on the **policy knobs** behind Code Integrity Guard's
    signed-only DLL loading. The invariant is identical to CIG's: **only images
    satisfying the configured signing policy may map into the process.** The two main
    flags express *which* signers are acceptable:

    - `BlockNonMicrosoftSignedBinaries` — only Microsoft (and typically WHQL) signed
      images may load.
    - `AllowStoreSignedBinaries` — additionally permit Microsoft Store-signed images.

    Enforcement is in the memory manager at map time, so reflective/injected mappings are
    gated the same as on-disk `LoadLibrary` calls. A non-conforming image fails with
    `STATUS_INVALID_IMAGE_HASH`.

## Walkthrough

High-level, conceptual (from Microsoft's public documentation):

1. The host sets the desired signing policy via the process-mitigation policy
   (`BlockNonMicrosoftSignedBinaries`, optionally with `AllowStoreSignedBinaries`).
2. The process runs under that policy.
3. An attacker tries to side-load or inject a non-conforming DLL.
4. The image signature is checked during the section/map; a non-Microsoft (and
   non-Store, if not allowed) image is rejected.
5. The DLL never loads, blocking module-based code execution / persistence.

!!! warning
    As with CIG generally, signature policies have been bypassed in research by abusing
    already-trusted signed code paths. Treat signed-only loading as defense-in-depth.

## Detection

- Exploit Protection / Defender events for blocked image loads in policy-enabled processes.
- `STATUS_INVALID_IMAGE_HASH` failures correlated with third-party plug-ins or injection.
- EDR alerts on unsigned-DLL load attempts inside hardened applications.

## Mitigation

- Apply the signing policy to attack-surface-heavy processes; prefer the strictest policy
  compatible with required dependencies.
- Combine with [Code Integrity Guard (CIG)](code-integrity-guard.md),
  [Arbitrary Code Guard](arbitrary-code-guard.md), and
  [Do not allow child processes](do-not-allow-child-processes.md).
- Validate in audit mode; sign or replace legitimate unsigned dependencies.

## References

- [Exploit protection reference (Microsoft Learn)](https://learn.microsoft.com/en-us/defender-endpoint/exploit-protection-reference)
- [Mitigating arbitrary native code execution in Microsoft Edge](https://blogs.windows.com/msedgedev/2017/02/23/mitigating-arbitrary-native-code-execution/)
