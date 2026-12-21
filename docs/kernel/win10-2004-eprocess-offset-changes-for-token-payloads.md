# Win10 2004 EPROCESS offset changes for token payloads

> Windows 10 2004 (20H1) reshuffled `_EPROCESS` field offsets, silently breaking every token-stealing payload that hard-codes `UniqueProcessId` / `ActiveProcessLinks` / `Token` — a portability and reliability lesson, not a vulnerability, but one that shapes how both attackers and defenders reason about kernel-shellcode versioning.

## Mechanism

!!! note
    A **token-stealing payload** walks the kernel's process list to copy the SYSTEM
    process's access token into the current process. It does so by hard-coding three
    offsets into `_EPROCESS`: `UniqueProcessId` (to recognise SYSTEM, PID 4),
    `ActiveProcessLinks` (the `_LIST_ENTRY` that threads all processes into a doubly
    linked list), and `Token` (the `_EX_FAST_REF` to the security token). The
    invariant the payload *assumes* is that these offsets are constant. They are
    **not**: `_EPROCESS` is an internal, undocumented structure that Microsoft
    re-lays-out across builds. Between earlier Windows 10 and 2004/20H1, all three
    offsets shifted substantially. A payload built for the wrong build dereferences
    the wrong field while crawling the list — "even one byte difference causes a bad
    dereference" — and bug-checks the machine instead of escalating.

The takeaway is structural: hard-coded offsets couple an exploit/payload to one exact
kernel build, so payloads must either *detect the build and select offsets* or *resolve
offsets dynamically* at runtime.

## Walkthrough

Conceptual flow of the token-steal and why 20H1 broke it (from the public keramas and
Connor McGarr write-ups — no live offsets reproduced here):

1. **Anchor on `current`.** The payload obtains the current `_KTHREAD`/`_EPROCESS`
   (classically via the `_KPCR`/`gs` base), giving a starting `_EPROCESS`.
2. **Walk `ActiveProcessLinks`.** Follow the `_LIST_ENTRY` forward, at each node
   subtracting the list-offset to recover the `_EPROCESS` base.
3. **Match SYSTEM.** Compare `UniqueProcessId` against `4`; SYSTEM is the source of a
   maximally privileged token.
4. **Copy the `Token`.** Read SYSTEM's `Token` fast-ref and write it over the current
   process's `Token`, then return cleanly. See
   [eprocess-token-stealing](eprocess-token-stealing.md) for the full primitive and
   [token-stealing-shellcode-smep-bypass](token-stealing-shellcode-smep-bypass.md) for
   how this rides on top of a code-exec/SMEP-bypass step.
5. **What 20H1 changed.** Each of the three offsets in steps 2–4 moved. A 1909-tuned
   payload now reads `UniqueProcessId` from the wrong slot, never matches PID 4 (or
   matches falsely), and walks `ActiveProcessLinks` through a non-list field — an
   immediate `BSOD`.

!!! warning
    Do **not** treat any published offset triple as evergreen. The correct engineering
    response (used in the public code) is to **detect the OS build** (e.g.
    `NtBuildNumber` / `KUSER_SHARED_DATA`) and index a per-build offset table, or to
    resolve offsets from symbols at runtime, rather than baking in constants.

??? example "How defenders/researchers recompute the offsets"
    - WinDbg on the exact target build: `dt nt!_EPROCESS` and inspect
      `UniqueProcessId`, `ActiveProcessLinks`, `Token`.
    - The **Vergilius Project**, which publishes parsed `_EPROCESS` layouts per
      Windows build, for cross-version diffing without a live kernel.
    - This is the same procedure a defender uses to write a build-aware *detection*
      that knows where a legitimate `Token` should and should not change.

## Detection

- **Behavioural (build-agnostic):** the *effect* of a successful token steal is
  invariant even though offsets drift — a non-SYSTEM process suddenly presents the
  SYSTEM token (its `Token`/`_EX_FAST_REF` now equals SYSTEM's). EDR/kernel callbacks
  (`PsSetCreateProcessNotifyRoutine`, object-callback or periodic integrity scans)
  that compare a process's token against its expected one catch the result
  regardless of which build's offsets were used.
- **Telemetry of the walk:** kernel shellcode that crawls `ActiveProcessLinks` from
  an unexpected context (non-image, RWX or recently-allocated executable kernel
  memory) is a strong signal; pair with CFG/HVCI/kCET violation events.
- **Crash forensics:** a wave of bug checks (e.g. invalid pointer dereference in
  attacker context) immediately after a kernel write primitive often *is* a payload
  using stale offsets against a patched/upgraded build — a useful "failed exploit"
  indicator in crash-dump triage.

## Mitigation

- **Not a patchable CVE** — this is offset drift, so there is no fix to apply; instead
  the relevant kernel mitigations harden the *technique* the payload depends on:
- **HVCI / Hypervisor-Protected Code Integrity** and **kCET/shadow stacks** make it
  hard to execute the unsigned token-stealing shellcode in the first place,
  independent of which offsets it would have used.
- **VBS / Credential Guard and KASLR** raise the cost of reliably locating the
  process list and SYSTEM `_EPROCESS`.
- **Keep builds current:** because payloads are build-coupled, staying on supported,
  patched builds means in-the-wild kits tuned to older layouts misfire (and crash
  loudly) rather than escalate silently.

## References

- [Windows 10 2004 (20H1) Token Stealing Payload and EPROCESS Changes (keramas)](https://keramas.github.io/2020/06/21/Windows-10-2004-EPROCESS-Structure.html)
- [Token Stealing Payloads Revisited on Windows 10 x64 (Connor McGarr)](https://connormcgarr.github.io/x64-Kernel-Shellcode-Revisited-and-SMEP-Bypass/)
- [Vergilius Project — Windows kernel struct layouts](https://www.vergiliusproject.com/)
