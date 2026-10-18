# Control Flow Guard (CFG)

> CFG is Windows' coarse-grained forward-edge CFI: indirect calls may only target addresses in a compiler-generated bitmap of valid function entry points.

## Mechanism

!!! note "Bug class / invariant"
    CFG enforces the **forward-edge** invariant: an indirect call/jump through a corrupted
    function pointer or vtable must land on a **legitimate function entry point**, not an
    arbitrary gadget. The compiler emits, per module, a **bitmap** marking every valid
    indirect-call target. At each instrumented indirect call site it inserts a guard check
    (`__guard_check_icall`) that consults the bitmap for the computed target. If the target
    is not a registered entry, the process is terminated. This blocks the common
    "overwrite a function pointer / vtable and jump to a gadget or stack pivot" step that
    follows many memory-corruption bugs.

## Walkthrough

High-level, conceptual (from Microsoft's public documentation):

1. Code is compiled and linked with CFG; the loader maps the per-module valid-target bitmap.
2. An attacker corrupts an indirect-call pointer (e.g. a heap-grooming + use-after-free
   that controls a vtable pointer).
3. Execution reaches the guarded indirect call; the guard check validates the target
   against the bitmap.
4. The attacker's gadget/non-entry address is not a registered target → the guard raises a
   fast-fail and the process terminates.

!!! warning
    CFG is **coarse-grained**: any valid function entry is allowed, so attackers pivot to
    *sensitive but valid* entries, abuse non-CFG modules, or use backward-edge (ROP) and
    data-only attacks. Finer-grained successors are
    [eXtended Flow Guard (XFG)](extended-flow-guard.md) and FineIBT; backward-edge needs
    [CET shadow stacks](cet-hardware-enforced-stack-protection.md).

## Detection

- Fast-fail / `FAIL_FAST_GUARD_ICALL_CHECK_FAILURE` crash telemetry on CFG-enabled processes.
- WER/Defender Exploit Protection events for CFG violations.
- EDR: early crashes in CFG-protected processes during untrusted-input handling; mixed
  loads of non-CFG modules into otherwise-protected processes.

## Mitigation

- Compile and link all modules with `/guard:cf`; avoid loading non-CFG modules into
  protected processes.
- Enable CFG via Exploit Protection where source recompilation isn't possible.
- Layer with [DEP](data-execution-prevention.md),
  [CET shadow stacks](cet-hardware-enforced-stack-protection.md), and
  [XFG](extended-flow-guard.md) for forward- and backward-edge coverage.

## References

- [Control Flow Guard (Microsoft Learn)](https://learn.microsoft.com/en-us/windows/win32/secbp/control-flow-guard)
- [Exploit protection reference (Microsoft Learn)](https://learn.microsoft.com/en-us/defender-endpoint/exploit-protection-reference)
