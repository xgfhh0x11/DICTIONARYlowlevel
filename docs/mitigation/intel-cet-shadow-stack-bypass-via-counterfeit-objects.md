# Intel CET Shadow Stack Bypass via Counterfeit Objects

> Counterfeit Object-Oriented Programming (COOP): chain whole existing C++ virtual functions through legitimate vtable call sites so no return address is ever corrupted, side-stepping the CET shadow stack entirely.

## Mechanism

!!! note "Why it works"
    The CET [shadow stack](intel-cet-shadow-stack.md) protects exactly one thing:
    the **backward edge**. A `RET` is checked against the protected return-address
    copy. COOP wins by never executing an attacker-controlled `RET` at all — it
    builds its computation purely out of **forward edges** that the program
    already takes legitimately.

    - The attacker forges **counterfeit C++ objects**: chosen `vptr` plus a few
      chosen data fields, planted in attacker-controlled memory (e.g. via heap
      overflow or use-after-free). Each fake object's `vptr` points at a real
      vtable so an existing virtual call dispatches to a real virtual function.
    - The chain is driven by a **main-loop gadget (ML-G)**: a real virtual
      function that iterates a container/array of object pointers and invokes a
      virtual method on each — for example a loop or a container destructor. By
      pointing that container at an array of counterfeit objects, the attacker
      makes one legitimate call site invoke a *sequence* of attacker-chosen
      virtual functions (**vfgadgets**).
    - Supporting vfgadgets do the work: `ARITH-G`/`W-G` perform arithmetic and
      memory writes by **overlapping counterfeit object fields** so one gadget's
      output field aliases the next gadget's input; `LOAD-R64-G` sets argument
      registers on x64; `ML-ARG-G` passes arguments through member variables on
      x86; `REC-G` provides recursion.
    - Crucially, every transfer is an **indirect `CALL` through a real vtable
      slot to a real virtual-function entry**. There is no corrupted return
      address (shadow stack sees matched `CALL`/`RET` pairs inside each callee)
      and no off-pad landing (each virtual function entry is a valid `ENDBR`, so
      coarse [IBT](intel-cet-indirect-branch-tracking.md) also passes).

    Bypass invariant: *a defense keyed on the backward edge cannot see a
    computation expressed entirely as legitimate forward virtual calls.* The
    shadow stack's matched-pair guarantee is satisfied while the attacker still
    achieves Turing-complete control.

## Walkthrough

This is conceptual reasoning over the published COOP construction; treat it as the
recipe an attacker follows, not a turnkey exploit.

**1. The target call site (an ML-G) already exists** — a virtual call inside a
loop over a container of object pointers:

```text
// existing program code (simplified)
for (auto *o : objects)      // attacker controls 'objects' storage
    o->vfunc();              // indirect CALL [vtable+slot] -> real virtual fn
```

**2. The attacker lays out counterfeit objects** so the loop dispatches a chosen
sequence of vfgadgets, with fields arranged to overlap for data flow:

```text
objects[0] -> {vptr=&Vtbl_A, f0=...}   // ARITH-G: writes into objects[1].f0
objects[1] -> {vptr=&Vtbl_B, f0=...}   // W-G:    stores to attacker target
objects[2] -> {vptr=&Vtbl_C, ...}      // LOAD-R64-G: load arg regs, then call
...
```

**3. Trigger the loop.** Each iteration is a normal virtual dispatch:

```text
CALL  qword ptr [rax]        ; rax = counterfeit vptr -> real virtual function
... function executes, RET matches its own CALL (shadow stack: OK) ...
; loop advances to next counterfeit object, repeat
```

No `RET` ever returns to attacker-injected code; the shadow stack never sees a
mismatch.

!!! warning "Why backward-edge defenses miss it"
    Shadow Stack only asserts that each `RET` matches the protected copy — true
    here, because the attacker reuses *entire* functions that return to their own
    callers. Plain IBT also passes: virtual-function entries carry `ENDBR`, the
    only target type COOP uses. COOP was shown Turing-complete and demonstrated
    against real targets (IE10, Firefox 36), defeating several C++-aware CFI
    defenses of its era.

## Mitigation

(*Residual risk / what actually stops it.*) COOP is not stopped by the shadow
stack or by coarse IBT. What raises the bar is **forward-edge type checking** that
constrains *which* function a given indirect/virtual call site may reach:
[FineIBT](fineibt.md) and [Clang CFI](clang-cfi.md)'s vcall/type-id checks reject a
counterfeit `vptr` whose target type does not match the call site, collapsing the
vfgadget set. Object-type-integrity / vtable-protection schemes similarly verify
the runtime type before dispatch. See also the broader
[COOP-for-CET-bypass](coop-for-intel-cet-bypass.md) and
[block-oriented programming](block-oriented-programming.md) families for related
whole-function reuse against CET.

## References

- Schuster, Tendyck, Liebchen, Davi, Sadeghi, Holz. *Counterfeit Object-oriented
  Programming: On the Difficulty of Preventing Code Reuse Attacks in C++
  Applications.* IEEE S&P 2015. —
  <https://www.ieee-security.org/TC/SP2015/papers-archived/6949a745.pdf>
- dangokyo. *Counterfeit Object-oriented Programming (COOP) — notes.* —
  <https://dangokyo.wordpress.com/2018/06/28/counterfeit-object-oriented-programming/>
