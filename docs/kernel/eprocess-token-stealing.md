# EPROCESS token stealing (EX_FAST_REF copy)

> A classic Windows kernel post-exploitation payload: copy the SYSTEM process's EPROCESS.Token over the attacker process's token so it inherits SYSTEM's security context.

## Mechanism

!!! note "The invariant that is broken"
    `_EPROCESS.Token` is an `_EX_FAST_REF` union where the low bits hold a
    reference count and the upper bits hold the actual token pointer. By copying
    the SYSTEM process's token value over the attacker process's token, the
    attacker process inherits SYSTEM's security context — the access check later
    reads the swapped token. The low reference-count bits must be masked off so a
    valid pointer is written. This is a *data-only* post-exploitation step that
    presumes an existing kernel write primitive (e.g. from
    [GDI bitmap R/W](gdi-bitmap-arbitrary-r-w-primitive.md) or a token-stealing
    shellcode).

## Walkthrough

Conceptual, high-level reproduction drawn from public writeups. All struct
offsets vary by Windows build and must be resolved per target.

1. Get the current thread `_KTHREAD` from the GS-based processor block, then
   dereference to the current `_EPROCESS`.
2. Walk the `ActiveProcessLinks` doubly-linked list of `_EPROCESS` structures.
3. At each node compare `UniqueProcessId` against 4 to identify the SYSTEM
   process (PID 4).
4. Read SYSTEM's `Token` field (an `_EX_FAST_REF`).
5. Mask off the low reference-count bits (e.g. `and cl, 0xf0` on x64) to recover
   the clean pointer.
6. Write the cleaned SYSTEM token into the current / attacker process's `Token`
   field.
7. Return cleanly; the attacker process now runs with SYSTEM privileges.

??? example "Why offsets drift"
    `Token`, `ActiveProcessLinks`, and `UniqueProcessId` offsets change across
    Windows builds (e.g. Win10 2004 shifted several), so robust payloads resolve
    them dynamically rather than hardcoding.

## Detection

- A process whose token / SID context changes to SYSTEM without a legitimate
  `CreateProcessAsUser` / service-launch path (EDR token-swap heuristics).
- Parent / child integrity-level mismatches: a medium-integrity process suddenly
  wielding SYSTEM.
- Kernel-mode code-execution telemetry (PatchGuard, HVCI / Code Integrity events)
  preceding the privilege change.
- Process-handle / lineage anomalies where the new SYSTEM process has a
  non-System parent.
- Behavioral correlation: a known LPE / driver exploit immediately followed by
  SYSTEM activity.

## Mitigation

- This is post-exploitation; the primary defense is preventing the kernel R/W or
  code-exec used to deliver it (patch driver/OS bugs).
- HVCI / VBS and Kernel CFG to block arbitrary kernel shellcode execution.
- SMEP / SMAP, kernel CET, and KASLR raise the cost of running the payload.
- Protected Process Light (PPL) and Credential Guard reduce downstream value,
  plus EDR token-tampering detections.
- Least privilege and attack-surface reduction so an attacker cannot reach a
  kernel write primitive in the first place.

## References

- [Exploit Development: Panic! At The Kernel - Token Stealing Payloads Revisited on Windows 10 x64 and Bypassing SMEP — Connor McGarr](https://connormcgarr.github.io/x64-Kernel-Shellcode-Revisited-and-SMEP-Bypass/)
