# Windows Hardware-enforced Stack Protection

> Windows' use of Intel CET shadow stacks to give the backward edge a hardware-protected second copy of every return address, so a stack overwrite that corrupts a saved return address is caught at `RET` instead of redirecting execution.

## Mechanism

!!! note "Why it works"
    [Control Flow Guard](windows-control-flow-guard.md) and
    [XFG](windows-extended-flow-guard.md) only police the forward edge; classic ROP
    works by overwriting **return addresses** on the normal stack. Hardware-enforced
    Stack Protection closes that gap using the processor's
    [Intel CET shadow stack](intel-cet-shadow-stack.md): a second, hardware-managed
    copy of return addresses that ordinary stores cannot write.

    - On every `CALL` the CPU pushes the return address to both the normal stack and
      the shadow stack; on `RET` it compares them. "Anytime a `ret` instruction
      happens, a comparison is made between the 'traditional' stack ... and the
      shadow stack ... If the return address ... doesn't match the shadow stack, we
      can infer someone corrupted the stack," and the CPU raises a control-protection
      (#CP) fault. CET "provides capabilities to defend against return-oriented
      programming (ROP) based malware attacks."
    - A binary opts in with the **`/CETCOMPAT`** linker option, which "tells the
      linker to mark the binary as CET Shadow Stack-compatible." "Generally, code
      changes are not needed and the only modification to the binary is a bit in the
      PE header"; the switch is x64-only and available from Visual Studio 2019.
    - Enforcement runs in two modes. **Compatibility mode** enforces shadow stacks at
      **module granularity** and is the recommended default, "as third-party DLLs may
      be injected into your process, and subsequently perform return address
      hijacking." **Strict mode** "strictly enforces shadow stack protections and
      will terminate the process if the intended return address is also not on the
      shadow stack."

    Invariant: *the value `RET` trusts is taken from a shadow stack the attacker
    cannot write*, so a corrupted normal-stack return address can only fault, never
    redirect control.

## Walkthrough

**1. Mark the binary CET-compatible.** Add the linker switch (x64):

```text
link /CETCOMPAT yourapp.obj
```

In the IDE: **Configuration Properties > Linker > Advanced > CET Shadow Stack
Compatible > Yes (/CETCOMPAT)**.

**2. The opt-in is a PE header bit**, so existing binaries can adopt it by relinking
without source changes (the loader and CPU supply the shadow stack at runtime).

**3. Behavior on a return-address overwrite.** A stack overflow that rewrites the
saved return address leaves the shadow copy intact; at `RET` the two disagree and
the processor delivers #CP, which Windows turns into a fatal exception rather than
transferring to the ROP gadget.

??? example "Kernel-mode shadow stacks (KCET)"
    Windows also applies CET shadow stacks in kernel mode. Kernel CET "REQUIRES that
    HVCI be enabled," because the Secure Kernel (VTL 1) manages shadow-stack
    integrity; a "restore token" is written near the top of each shadow stack and
    validated by the CPU when context is restored after exceptions, so legitimate
    stack switches stay protected while corruption faults.

!!! warning "Compatibility vs strict"
    Compatibility mode is intentionally lenient at module boundaries to tolerate
    injected non-CET DLLs; it does not give the full guarantee until every loaded
    module is CET-compatible and strict mode is in force.

## Detection

`dumpbin`/BinSkim and process-mitigation queries
(`ProcessUserShadowStackPolicy`) report whether shadow stacks are enabled and in
which mode; a shadow-stack violation surfaces as a control-protection fast-fail.

## Mitigation

(*Residual risk / how it's bypassed.*) Shadow stacks cover the **backward edge
only**. Forward-edge hijacks — corrupting an indirect `CALL`/`JMP` target, JOP, or
counterfeit-object
style C++ virtual-call reuse — bypass it entirely and still need CFG/XFG (and on
the forward edge, IBT-class tracking). Compatibility mode's module-granular
enforcement leaves a window for injected non-CET DLLs to perform return-address
hijacking, and pure data-only attacks that never corrupt a return address are
untouched. The construct is part of a layered scheme with
[CFG](windows-control-flow-guard.md), [XFG](windows-extended-flow-guard.md) and
[kernel CFG](windows-kernel-cfg.md); none alone is sufficient.

## References

- Microsoft Learn. */CETCOMPAT (CET Shadow Stack compatible).* —
  <https://learn.microsoft.com/en-us/cpp/build/reference/cetcompat?view=msvc-170>
- Microsoft. *Developer Guidance for Hardware-enforced Stack Protection.* —
  <https://techcommunity.microsoft.com/blog/windowsosplatform/developer-guidance-for-hardware-enforced-stack-protection/2163340>
- Connor McGarr. *Exploit Development: Investigating Kernel Mode Shadow Stacks on
  Windows.* — <https://connormcgarr.github.io/km-shadow-stacks/>
