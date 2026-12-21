# Function-Oriented Programming (FOP)

> Code-reuse attack that chains whole functions as gadgets via a dispatcher, avoiding return-address manipulation to evade CFI.

## Mechanism

Function-Oriented Programming chains *whole functions* — rather than short
instruction-suffix gadgets ending in `ret` — as its reuse gadgets. Unlike ROP, FOP does
not alter return addresses; each "gadget" enters an existing function at its legitimate
entry point, and a special **dispatcher function gadget** glues the function-gadgets into
a chain and dispatches between them.

!!! note
    Because every transfer targets a function's legal entry address, FOP avoids the
    abnormal return-to-non-call-site behavior that backward-edge defenses look for. The
    introducing paper (Guo, Chen, Shi — IEEE CNS 2018) shows it bypasses coarse-grained
    CFI and even some fine-grained techniques such as shadow-stack protection, and
    contributes algorithms plus a tool to locate FOP gadgets.

## Walkthrough

The construction first requires locating a *dispatcher function gadget*: a function that
can be repeatedly re-entered and used to glue the other function-gadgets into a chain
(analogous to the loader/dispatcher gadget concept in `jump-oriented-programming`, but at
whole-function granularity). Each chained gadget is the entry of an existing C function,
so indirect-branch and shadow-stack checks that flag returns to non-call-preceded sites do
not trigger.

!!! warning
    "FOP" is overloaded. The authoritative *exploitation* meaning is the Guo–Chen–Shi 2018
    code-reuse attack. Practitioners also loosely say "function-oriented" to mean chaining
    entire library functions as ROP-style gadgets (overlapping with `ret2libc`/ROP
    chaining); and unrelated software-engineering posts use "FOP" for a programming
    paradigm. Only the first is this technique.

## Mitigation

FOP specifically targets the limits of CFI, so the relevant defenses are stronger
forward-edge CFI (precise call-target restriction), call-graph/path-sensitive policies,
and combining a backward-edge shadow stack with strict forward-edge enforcement. Generic
mitigations (ASLR, fine-grained code randomization, CET-style indirect-branch tracking)
also shrink the usable function-gadget and dispatcher surface.

## References

- [Function-Oriented Programming: A New Class of Code Reuse Attack in C Applications (IEEE CNS 2018)](https://ieeexplore.ieee.org/document/8433189/)
- [DBLP record (Guo, Chen, Shi, 2018)](https://dblp.org/search/publ/api?q=Function-Oriented+Programming+New+Class+Code+Reuse+Attack)
