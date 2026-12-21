# COOP for Intel CET Bypass

> Counterfeit Object-Oriented Programming chains whole C++ virtual functions through a counterfeit object array — using only legitimate call/ret pairs, so it neither desynchronizes the CET shadow stack nor lands off an `endbr`.

## Mechanism

!!! note
    COOP (Schuster et al., S&P 2015) invokes chains of virtual functions already
    present in the binary, each through its normal call site. **Shadow-stack
    survival:** every virtual call has a matching `ret`, so the hardware shadow
    stack stays synchronized — no return address is overwritten, so the
    shadow-stack compare never fails. **IBT survival:** vfgadgets are CFG-valid
    C++ virtual functions whose legitimate entry points already begin with
    `endbr64`, so forward-edge IBT checks pass. The chain is orchestrated by a
    **main-loop vfgadget** ("Looper") that iterates over an attacker-arranged
    array of counterfeit object pointers, dispatching each via the program's own
    indirect-call mechanism.

The invariant CET enforces (returns match the shadow stack; indirect branches
land on `endbr`) is satisfied by construction — COOP uses only well-formed
virtual dispatch.

## Walkthrough

A type-confusion bug points a vtable pointer at an attacker-built **counterfeit
object array**. The Looper reads each object pointer and dispatches it through
the CFG-approved indirect call (e.g. `__guard_dispatch_icall_fptr`), which lands
on an `endbr64`:

```asm
mov  rbx, [rcx+0x40]    ; gadget array base from counterfeit object
loop_start:
  mov  rax, [rbx]       ; next vfgadget pointer
  call __guard_dispatch_icall_fptr   ; CFG-approved indirect call -> endbr64
  mov  rbx, [rbx+0x20]  ; advance to next gadget
  test rbx, rbx
  jnz  loop_start
```

An **Invoker** vfgadget then reads a function pointer at `this+0x10` (e.g.
`WinExec`) and its argument at `this+0x08` (e.g. `"cmd.exe /C calc"`) and calls
through the same dispatcher. Each vfgadget's call/`ret` pair balances, so the
shadow stack stays consistent throughout — CET sees only ordinary polymorphic
dispatch.

!!! warning
    The "survives IBT" claim was partly forward-looking at publication: full IBT
    enforcement on Windows was not yet deployed. The `endbr64`-target argument is
    sound, but real-world IBT-enabled COOP demonstrations remain limited.

## Mitigation

IBT alone is coarse — any `endbr64`-prefixed virtual function is reachable.
Pair it with **fine-grained forward-edge type checks** (vtable/type-based CFI
such as VTV, or [FineIBT](fineibt.md) per-callsite tags) and validate
object/vtable provenance to reject counterfeit objects. Shadow stack is
necessary but, as COOP shows, insufficient against virtual-call-only chains.
See [Intel CET shadow stack bypass via counterfeit objects](intel-cet-shadow-stack-bypass-via-counterfeit-objects.md).

## References

- [Bypassing Intel CET with Counterfeit Objects — OffSec / Matteo Malvica](https://www.offsec.com/blog/bypassing-intel-cet-with-counterfeit-objects/)
- [Counterfeit Object-oriented Programming (Schuster et al., IEEE S&P 2015)](https://www.ieee-security.org/TC/SP2015/papers-archived/6949a745.pdf)
