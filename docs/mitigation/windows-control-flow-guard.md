# Windows Control Flow Guard

> Compiler + OS forward-edge control-flow integrity that constrains every indirect call to a precomputed set of valid function-entry targets, so a corrupted function pointer can only reach a legal entry point or terminate the process.

## Mechanism

!!! note "Why it works"
    A classic exploit corrupts a function pointer (or C++ vtable entry) so that an
    indirect `call`/`jmp` lands on attacker-chosen code. Control Flow Guard (CFG)
    breaks that by enforcing an invariant on the **forward edge**: *an indirect call
    may only transfer to an address the build system already proved is a legal
    indirect-call target.*

    - At build time, "all indirect calls in your code are analyzed to find every
      location that the code can reach when it runs correctly. This information is
      stored in extra structures in the headers of your binaries." The linker
      collects these into the **Guard CF Function Table** (the "FID table"), an RVA
      list of valid target entry points, and marks the PE as `CF Instrumented` /
      `FID table present`.
    - The compiler "injects a check before every indirect call ... that ensures the
      target is one of the verified locations." The check calls through
      `__guard_check_icall_fptr`. In a CFG-unaware binary this points at a no-op
      stub (preserving backward compatibility); on a CFG-aware OS the loader
      rewrites it to `ntdll!LdrpValidateUserCallTarget`.
    - The validator consults a **bitmap** maintained by the kernel that "efficiently
      maintains state that identifies valid indirect call targets." Each bit
      corresponds to an aligned slice of address space; a target whose bit is clear
      is rejected. `VirtualAlloc`/`VirtualProtect` mark executable committed pages
      valid by default, and `SetProcessValidCallTargets` lets a JIT manage targets
      dynamically.
    - "When a CFG check fails at runtime, Windows immediately terminates the
      program" — a failed `LdrpValidateUserCallTarget` raises a fast-fail
      (`STATUS_STACK_BUFFER_OVERRUN`, `0xC0000409`).

    Invariant: *the destination of an indirect call is drawn from a build-time,
    OS-protected whitelist of function entry points the attacker cannot extend.*

## Walkthrough

**1. Build with CFG.** Pass `/guard:cf` to the compiler and `/GUARD:CF` to the
linker; `/DYNAMICBASE` (ASLR) is also required.

```text
cl /guard:cf test.cpp /link /guard:cf
```

`/guard:cf` "causes the compiler to analyze control flow for indirect call targets
at compile time, and inserts code at runtime to verify the targets. By default,
`/guard:cf` is off and must be explicitly enabled."

**2. Confirm the binary opted in** with `dumpbin`:

```text
dumpbin /headers /loadconfig test.exe
```

??? example "Expected indicators"
    ```text
    OPTIONAL HEADER VALUES
        ...
        DLL characteristics:
            Guard

    Guard Flags
        CF Instrumented
        FID table present
    ```
    "CFG-enabled binaries have `Guard` in the list of EXE or DLL characteristics,
    and Guard Flags include `CF Instrumented` and `FID table present`."

**3. What the inserted check looks like.** Before each indirect call the compiler
emits a load of `__guard_check_icall_fptr` and calls it with the target in `rcx`;
the OS routine indexes the CFG bitmap for that target and fast-fails if the bit is
clear.

!!! warning "Coverage gaps weaken the whitelist"
    "Failing to enable CFG for all code can open gaps in the protection." A module
    not built with `/guard:cf` performs unchecked indirect calls, and JIT regions
    created `PAGE_TARGETS_INVALID`/`PAGE_TARGETS_NO_UPDATE` must register targets
    themselves or become unreachable.

## Detection

`dumpbin /loadconfig`, Windows Defender Exploit Guard / process-mitigation policy
queries (`ProcessControlFlowGuardPolicy`), and BinSkim can flag non-CFG modules
loaded into a CFG process. A CFG violation surfaces as a `0xC0000409` fast-fail
crash.

## Mitigation

(*Residual risk / how it's bypassed.*) CFG is a **forward-edge** mitigation only:
it does **not** protect return addresses, so classic ROP that overwrites a saved
return address on the stack is entirely unaffected — that is the job of
[hardware-enforced stack protection](windows-hardware-enforced-stack-protection.md)
(Intel CET shadow stacks). Even on the forward edge the whitelist is *coarse*:
any function **entry point** in the FID table is a legal target, so an attacker can
redirect a call to a different but valid sensitive function. Other documented
weaknesses include calling into the middle of a function via a target that is
nonetheless bitmap-valid in some layouts, abusing suppressed/exported call targets,
and non-CFG modules. The type-aware successor
[eXtended Flow Guard](windows-extended-flow-guard.md) tightens the target set, and
[kernel CFG](windows-kernel-cfg.md) extends the model into `ntoskrnl`.

## References

- Microsoft Learn. *Control Flow Guard for platform security.* —
  <https://learn.microsoft.com/en-us/windows/win32/secbp/control-flow-guard>
- Microsoft Learn. */guard (Enable Control Flow Guard).* —
  <https://learn.microsoft.com/en-us/cpp/build/reference/guard-enable-control-flow-guard?view=msvc-170>
- Microsoft Learn. */GUARD (Enable Guard Checks).* —
  <https://learn.microsoft.com/en-us/cpp/build/reference/guard-enable-guard-checks?view=msvc-170>
