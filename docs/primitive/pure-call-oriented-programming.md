# Pure-Call Oriented Programming

> A code-reuse model that chains gadgets ending in `call` (rather than `ret` or `jmp`), using a dispatcher to drive control flow — demonstrated Turing-complete using only call-terminated sequences found in glibc.

## Mechanism

!!! note "The invariant"
    Classic code-reuse attacks chain short instruction sequences ("gadgets") that end in a control-transfer instruction: **ROP** uses `ret`-terminated gadgets, **JOP** uses indirect `jmp`-terminated gadgets. Defenses and detectors often key on *those* terminators (e.g. shadow stacks watch `ret`; gadget-frequency heuristics flag dense `ret`/`jmp` chains).

    **Pure-Call Oriented Programming (PCOP)** removes that assumption: every functional gadget ends in an **indirect `call`**. The security-relevant property is that a `call` is not just a jump — it *pushes a return address* onto the stack and the called sequence may itself contain further side effects. PCOP's contribution is showing how to (a) discover call-terminated gadgets, (b) neutralize or absorb the side effects of the pushed return address, and (c) chain them through a **dispatcher gadget** that advances an attacker-controlled index/table, analogous to JOP's dispatcher but for calls. The authors report that suitable call-gadgets exist inside GNU libc and that the resulting model is **Turing-complete**.

    Why it matters defensively: a control-flow-integrity or anti-ROP scheme that only constrains `ret`/`jmp` edges, or that whitelists call *targets* without constraining the *chaining*, can be evaded by an attack expressed purely in `call` edges. A reduced "TinyCOP" variant is described as further resisting contemporary code-reuse defenses.

## Walkthrough

Conceptual structure (no concrete gadget addresses — these are binary/version specific):

```
[ functional gadget ]  ... ; call [reg/mem]   -> performs one operation, then transfers
[ dispatcher gadget ]  advance index; call next_gadget_from_table
```

High-level steps a PCOP construction follows:

1. **Gadget catalogue.** Scan a target image (e.g. libc) for sequences that perform a useful primitive and terminate in an indirect `call`, recording the side effect of the implicit return-address push.
2. **Dispatcher.** Select a gadget that, each iteration, reads the next gadget pointer from an attacker-controlled table and `call`s it — the engine that strings the chain together.
3. **Side-effect handling.** Because each `call` pushes a return address, layouts must tolerate or consume those pushes (the analogue of accounting for ROP "padding" qwords).
4. **Composition.** Combine arithmetic/load/store/branch gadgets to express arbitrary computation (the Turing-completeness claim).

!!! warning "Conceptual catalogue entry"
    This entry is intentionally high-level. PCOP is an academic demonstration of *expressiveness*, not a turnkey exploit; the gadget set, dispatcher, and table layout are entirely specific to the target binary and toolchain. Treat it as a model for understanding why call-only defenses matter, not a recipe.

## Detection

- Indirect `call` edges into the *middle* of functions or to non-function-entry addresses — a hallmark of call-gadget reuse; coarse-grained CFI and branch-target telemetry can flag these.
- Abnormally high frequency of short, back-to-back indirect calls (call-chain density) without matching natural call/return pairing.
- Shadow-stack mismatches are *less* informative for PCOP than for ROP, so defenders should not rely on `ret`-only monitoring.

## Mitigation

- **Fine-grained / forward-edge CFI** that constrains indirect-call *targets* to valid function entries breaks the "call into gadget" step.
- **Intel CET — IBT (Indirect Branch Tracking)** requires indirect call/jmp targets to be `ENDBR`-marked, removing most mid-function call gadgets.
- Gadget-reduction at compile/link time and ASLR/PIE (so the gadget/table addresses are unknown without a leak).

## References

- [Pure-Call Oriented Programming (PCOP): chaining the gadgets using call instructions — Springer, Journal of Computer Virology and Hacking Techniques (2017)](https://link.springer.com/article/10.1007/s11416-017-0299-1)
- [PCOP — Semantic Scholar entry](https://www.semanticscholar.org/paper/Pure-Call-Oriented-Programming-(PCOP):-chaining-the-Sadeghi-Niksefat/95ab7478d6b97a3d26e594cb553c8609b8e5d6be)

See also: [call-oriented-programming](call-oriented-programming.md), [jump-oriented-programming](jump-oriented-programming.md), [return-oriented-programming](return-oriented-programming.md).
