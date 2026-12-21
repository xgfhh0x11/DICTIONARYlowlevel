# Loop Gadget / Main-Loop Gauge (COOP control)

> The dispatcher vfgadget at the heart of Counterfeit Object-Oriented Programming (COOP): a real loop that walks an attacker-arranged container of counterfeit objects and invokes a virtual function on each — chaining whole methods without ever forging a return address.

## Mechanism

!!! note
    COOP (Schuster et al., IEEE S&P 2015) sidesteps coarse CFI by reusing
    **entire existing virtual functions** ("vfgadgets") reached through
    **legitimate virtual call sites**. The main-loop gadget (ML-G, the
    "Looper") is the linchpin: it is a real loop in the binary that iterates
    over a container of object pointers and dispatches a virtual call on each
    element. The defender's invariant to understand: a CFI policy that only
    checks "is the indirect target a valid function entry / a method in *some*
    vtable?" is satisfied by **every** COOP step, because each call lands on a
    genuine virtual-function entry through a genuine call site. No return
    address is corrupted, so shadow-stack / return-edge defences see nothing.
    The attacker supplies counterfeit C++ objects (fake `vptr` → fake vtable);
    the ML-G's own loop becomes the control-flow engine, with argument-loader
    and invoker vfgadgets passing data through overlapping object fields.

The takeaway for a defender: forward-edge protection must be **precise**
(type/signature-checked targets, not just "any vtable method"), and object
integrity (vptr provenance) matters. Coarse-grained CFI alone does not
constrain the ML-G dispatch.

## Walkthrough

Conceptually the ML-G is a loop that reads object pointers from a
container and dispatches one virtual call per iteration. An illustrative
shape (not a working exploit):

```asm
        mov   rbx, [rcx+0x40]    ; load array base from a counterfeit object field
loop:
        mov   rax, [rbx]         ; rax = next object pointer
        mov   rdx, [rax]         ; rdx = its (fake) vtable
        call  [rdx+OFF]          ; legitimate virtual call -> a vfgadget
        mov   rbx, [rbx+0x20]    ; advance to next element
        test  rbx, rbx
        jnz   loop
```

Each `call [rdx+OFF]` is exactly the kind of indirect call a coarse CFI
target set permits. The COOP "program" is the prearranged array of
counterfeit objects, the way a ROP chain is an array of return addresses.

!!! warning
    This is a conceptual control-flow sketch for understanding the defensive
    gap, not a weaponized chain. Real COOP requires a memory-write primitive
    to place counterfeit objects and a concrete ML-G/vfgadget set in the
    target binary; offsets are entirely target-specific.

??? example "COOP vfgadget taxonomy (Schuster et al.)"
    The paper names a small set of reusable gadget roles. Representative
    types referenced in follow-up analyses:

    ```text
    ML-G      main-loop gadget (the Looper / dispatcher)
    ML-ARG-G  main loop that also forwards arguments to callees
    ARG-G     argument loader (populate a register/field for the next call)
    INV-G     invoker (call an arbitrary API function pointer)
    W-SA-G    write gadget (store-to-attacker-address)
    W-COND-G  conditional / loop-counter write
    ```

    The ML-G is what makes the rest composable: without a loop that re-enters
    virtual dispatch, individual vfgadgets cannot be chained.

## Mitigation

Precise forward-edge CFI defeats arbitrary COOP dispatch:
[Clang CFI](clang-cfi.md) and [FineIBT](fineibt.md) check call-target *type*
or tag, not merely "is it a function". COOP is the motivating bypass for
[COOP against Intel CET](coop-for-intel-cet-bypass.md): because COOP never
manipulates return addresses, a shadow stack alone does not stop it —
forward-edge precision is the property that matters. Compare the broader
expressivity discussion in [control-flow bending](control-flow-bending.md).

## References

- [Counterfeit Object-oriented Programming (Schuster et al., IEEE S&P 2015)](https://www.ieee-security.org/TC/SP2015/papers-archived/6949a745.pdf)
- [Bypassing Intel CET with Counterfeit Objects (M. Malvica)](https://www.matteomalvica.com/blog/2022/09/22/bypassing-intel-cet-counterfeit-objects/)
