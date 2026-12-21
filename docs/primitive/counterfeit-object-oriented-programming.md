# Counterfeit Object-Oriented Programming (COOP)

> Turing-complete code reuse by invoking whole C++ virtual functions through forged objects.

## Mechanism

COOP achieves arbitrary computation **without injecting code pointers and without
returning into the middle of functions** — it only ever invokes whole, existing C++
virtual functions ("vfgadgets") through legitimate existing virtual call sites. The
attacker fills memory with **counterfeit objects** whose `vptr` fields point at
existing vtables, so each virtual dispatch resolves to a chosen vfgadget. Counterfeit
objects are laid out so their fields overlap: the output field of one gadget becomes
the input field of the next, passing data along the chain.

!!! note
    COOP was designed to defeat coarse-grained CFI and vtable-protection schemes:
    every call target is a *legitimate* virtual function entry, and every call site
    is a *real* virtual call, so backward-edge and simple forward-edge checks pass.

## Walkthrough

The sequencing primitive is the **Main-Loop Gadget (ML-G)**: an existing virtual
function that iterates over a container of object pointers and invokes a virtual
function on each. The attacker supplies a counterfeit container of pointers to
counterfeit objects, so the ML-G drives the whole chain — the COOP analogue of the
ROP "return".

```cpp
// An ML-G is an existing virtual function shaped like this loop:
for (auto *obj : this->container)   // attacker-controlled array of counterfeit-object ptrs
    obj->virtualFunc();             // each call resolves through a faked vptr -> vfgadget

// Counterfeit object the attacker forges in memory:
//   [ vptr -> existing vtable (or offset into one) ]
//   [ field A ]   <-- overlaps next object's field to pass data
//   [ field B ]
```

The paper classifies vfgadgets by role: **ML-G** (dispatcher), **REC-G** (recursion),
**ARITH-G** (arithmetic), **W-G**/**R-G** (write/read via fields), **INV-G** (invoke
an API such as `system`). Chaining ARITH-G + W-G + INV-G under an ML-G yields
Turing-complete computation and an eventual call into a sensitive API.

## Mitigation

Fine-grained / type-aware forward-edge CFI that checks the *static type* expected at
each virtual call site (e.g. clang CFI `-fsanitize=cfi-vcall`), and vtable-pointer
integrity that verifies the object actually owns that vtable. Coarse CFI, shadow
stacks, and naive vtable-in-rodata checks do **not** stop COOP.

## References

- [Schuster et al., "Counterfeit Object-oriented Programming", IEEE S&P 2015](https://www.ieee-security.org/TC/SP2015/papers-archived/6949a745.pdf)
- [IEEE Xplore record](https://ieeexplore.ieee.org/abstract/document/7163058/)
