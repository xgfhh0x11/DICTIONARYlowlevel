# Loop-Oriented Programming (LOP)

> A code-reuse attack that chains whole legitimate functions through an attacker-controlled dispatcher loop, so the call/return pattern looks normal and bypasses coarse-grained CFI and shadow-stack defenses that stop ROP/JOP.

## Mechanism

!!! note "Invariant abused"
    Coarse-grained Control-Flow Integrity (CFI) and shadow stacks defeat classic Return-Oriented Programming by constraining *where* indirect branches and returns may go: returns must hit valid call-preceded sites, indirect calls must hit valid function entries. LOP (Lan, Li, Sun, Su, Liu, Zeng — "Loop-Oriented Programming: A New Code Reuse Attack to Bypass Modern Defenses", IEEE TrustCom/BigDataSE/ISPA 2015) observes that **calling entire functions from their legitimate entry points, driven by a loop, satisfies all of those rules**. Each iteration of an attacker-controlled loop performs an indirect call to a real function entry — a target every coarse CFI policy already permits — and each function returns normally to the loop body, so the shadow stack stays balanced. The "gadgets" are whole functions instead of short ROP snippets, and the glue is an ordinary loop rather than a chain of `ret`s, which is why neither return-address checking nor entry-point CFI flags it. The original PoC targets Internet Explorer 8 on 32-bit x86.

## Walkthrough

LOP is conceptual rather than a single runnable PoC; the structure is a dispatcher loop iterating over an attacker-controlled table of (function pointer, arguments):

```c
// Attacker-controlled data, reached via a memory-corruption write primitive.
struct invocation { void *fn; void *args; };
struct invocation chain[] = {
    { &VirtualProtect_thunk, &vp_args },   // make shellcode page +X
    { &memcpy_thunk,         &cpy_args },   // stage payload
    { &shellcode_entry,      0          },  // pivot
};

// A legitimate loop already present in the target (the "loop gadget"):
for (i = 0; i < n; i++) {
    invoke = table[i].fn;     // indirect CALL to a real function ENTRY
    invoke(table[i].args);    // returns normally -> shadow stack balanced
}
```

The attack needs (1) a memory-corruption bug to populate `table`/the loop's iteration state, (2) a *loop gadget* — a real loop in the binary that indirectly calls a pointer it reads from attacker-controlled memory each iteration — and (3) useful whole-function "macro-gadgets" (e.g. `VirtualProtect`, `memcpy`) reachable by their legitimate entries.

!!! warning "Why classic defenses miss it"
    - **Coarse CFI**: every indirect call lands on a *valid function entry*, so the policy is satisfied.
    - **Shadow stack / return-address checks**: every callee returns to its caller (the loop body), so the stack never desynchronizes — unlike ROP where each gadget ends in `ret` into the middle of the chain.
    - **Gadget-density heuristics**: there are no short `pop;pop;ret` sequences to count; the building blocks are entire functions.

    Fine-grained CFI, call-graph- and argument-aware policies, or hardware that constrains *which* function may be called *from which* site (and with what context) are what actually raise the bar.

## Detection

Behavioral monitoring of an indirect-call site whose target pointer is read from writable data and varies wildly across loop iterations is a strong signal. Call-stack/argument anomaly detection (e.g. a benign loop suddenly invoking `VirtualProtect` with RWX arguments) catches the misuse even though each individual transfer is CFI-valid.

## Mitigation

Fine-grained / context-sensitive CFI, call-graph integrity that ties each call site to its statically intended callee set, Code-Pointer Integrity (CPI) protecting the function-pointer table the loop reads, and W^X plus API-call sentinels around dangerous functions (`VirtualProtect`/`mprotect`) all blunt LOP. The underlying memory-corruption primitive that seeds the dispatcher table remains the prerequisite to remove.

## References

- [Loop-Oriented Programming: A New Code Reuse Attack to Bypass Modern Defenses — IEEE Xplore (TrustCom 2015)](https://ieeexplore.ieee.org/document/7345282/)
- [Loop-Oriented Programming — Semantic Scholar (paper record, Lan/Li et al.)](https://www.semanticscholar.org/paper/Loop-Oriented-Programming:-A-New-Code-Reuse-Attack-Lan-Li/36508544e6958679733d9dcfe67c32dbc3313cf8)
