# CET Hardware-enforced Stack Protection (shadow stack)

> Intel/AMD CET shadow stacks keep a hardware-protected copy of return addresses so backward-edge control-flow hijacks (ROP) are detected at `RET`.

## Mechanism

!!! note "Bug class / invariant"
    The security invariant CET shadow stacks enforce is: **a function returns only to the
    address that actually called it.** Classic ROP breaks this — an attacker who controls
    the (writable) call stack overwrites saved return addresses to chain together
    "gadgets" ending in `RET`. Hardware-enforced Stack Protection (Intel CET / AMD
    Shadow Stack) maintains a second, **hardware-protected** shadow stack that the CPU
    writes on every `CALL` and validates on every `RET`. The shadow stack lives in pages
    marked with special shadow-stack semantics; ordinary stores cannot forge it. On `RET`,
    the CPU compares the normal-stack return address against the shadow-stack copy; a
    mismatch raises a `#CP` (control-protection) exception. Because the corrupted return
    address never reached the shadow stack, the divergence is caught structurally rather
    than heuristically.

## Walkthrough

High-level, conceptual (from Microsoft's public documentation):

1. A process or kernel opts in (user mode sets a PE-header bit via a linker flag;
   kernel mode is configured system-wide on supporting hardware — 11th-gen Intel Core
   or AMD Zen 3 and newer).
2. On each `CALL`, the return address is pushed to both the data stack and the shadow stack.
3. A vulnerability gives the attacker a stack-buffer overflow; they overwrite the saved
   return address with a gadget pointer — the classic ROP setup.
4. At `RET`, the CPU pops the (forged) data-stack address but compares it to the
   pristine shadow-stack address.
5. The mismatch triggers `#CP`; the OS treats it as a fatal control-protection fault and
   terminates the offending thread/process before the gadget executes.

!!! warning
    CET protects the **backward edge** only. Forward-edge hijacks (indirect calls/jumps)
    require Indirect Branch Tracking — see
    [Control-flow Enforcement for indirect branch](control-flow-enforcement-for-indirect-branch.md).
    Counterfeit-object and JOP-style attacks that avoid `RET` can still be relevant.

## Detection

- `#CP` (control-protection) exception / crash telemetry — repeated `STATUS` crashes on
  CET-enabled processes are a strong signal of an attempted ROP chain.
- Windows Event logs / WER reports referencing control-flow protection faults.
- EDR: processes that opt into shadow stacks but crash early during untrusted input
  handling; correlate with exploit-delivery vectors (documents, browser renderers).
- Audit-mode rollout (log-without-block) to surface compatibility issues and would-be
  violations before enforcement.

## Mitigation

- Enable Hardware-enforced Stack Protection (user mode) and Kernel-mode Hardware-enforced
  Stack Protection on supported CPUs.
- Compile with the shadow-stack/CET-compatible linker flag so binaries request protection.
- Combine with [Control Flow Guard](control-flow-guard.md) /
  [eXtended Flow Guard](extended-flow-guard.md) for forward-edge coverage and
  [Data Execution Prevention](data-execution-prevention.md) so code cannot be injected directly.
- Keep CPU microcode and OS patched.

## References

- [Understanding Hardware-enforced Stack Protection (Microsoft)](https://techcommunity.microsoft.com/blog/windowsosplatform/understanding-hardware-enforced-stack-protection/1247815)
- [Kernel Mode Hardware-enforced Stack Protection (Microsoft Learn)](https://learn.microsoft.com/en-us/windows-server/security/kernel-mode-hardware-stack-protection)
- [Developer Guidance for Hardware-enforced Stack Protection (Microsoft)](https://techcommunity.microsoft.com/blog/windowsosplatform/developer-guidance-for-hardware-enforced-stack-protection/2163340)
