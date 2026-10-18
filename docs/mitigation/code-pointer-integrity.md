# Code-Pointer Integrity

> Isolate all code pointers (and pointers that may reach them) into a protected safe region, giving a guaranteed defense against control-flow hijacking; SafeStack is its shipped component.

## Mechanism

!!! note
    CPI (Kuznetsov et al., OSDI 2014) guarantees the integrity of all
    **sensitive pointers**: every code pointer (function pointers, return
    addresses, vtable pointers) plus every data pointer that may *transitively*
    reach a code pointer, computed by a static type-based over-approximation.
    These are relocated into an isolated **safe region** that ordinary,
    attacker-controllable memory operations cannot reach — so corrupting a buffer
    in normal memory can never overwrite a protected pointer. The guarantee is
    *by construction* (the pointers are simply unreachable), which is stronger
    than CFI: CFI only restricts *where* a corrupted pointer may send control,
    whereas CPI prevents the corruption itself.

**CPS** (Code-Pointer Separation) is the relaxed, lower-overhead variant —
protecting only direct code pointers, not the full transitive closure.
**SafeStack** splits the stack into a *safe stack* (return addresses, spills,
safely-accessed locals) and an *unsafe stack* (buffers), so stack overflows
cannot reach return addresses.

## Walkthrough

SafeStack is the upstreamed component; enable at compile and link time:

```sh
clang -fsanitize=safe-stack -o app app.c
```

Return addresses, register spills, and safely-accessed locals go on the safe
stack; arrays and address-taken locals go on the unsafe stack, so an overflow on
the unsafe stack cannot corrupt return addresses. The runtime API
`__safestack_get_unsafe_stack_ptr()` (`<sanitizer/safestack_interface.h>`)
returns the current unsafe stack pointer.

The safe region is isolated by **hardware segmentation on x86-32** (a dedicated
segment register) and by **information hiding + randomization on x86-64**, which
lacks usable segmentation.

??? example "Reported overhead"
    SafeStack: < 0.1% average (sometimes a speedup from cache locality). Full
    CPI: low-single-digit %. CPS: lower still, on SPEC-class benchmarks.

## Mitigation

On x86-64 the safe region is protected only by **information hiding**, not
hardware enforcement. Evans et al., "Missing the Point(er)" (IEEE S&P 2015),
show a data-pointer overwrite combined with an information-disclosure primitive
can de-randomize the hidden region and then modify it — defeating CPI on
architectures without segmentation. See also
[ASLR](address-space-layout-randomization.md) info-leak bypasses and
[CHERI capabilities](cheri-capabilities.md) for hardware-enforced pointer
integrity.

## References

- [Code-Pointer Integrity (Kuznetsov et al., OSDI 2014)](https://dslab.epfl.ch/pubs/cpi.pdf)
- [SafeStack — Clang documentation](https://clang.llvm.org/docs/SafeStack.html)
