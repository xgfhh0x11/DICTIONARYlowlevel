# Spectre-BTB same-address-space in-place

> Spectre-BTB (branch target injection / Variant 2) where the Branch Target Buffer is mistrained by the victim's *own* execution of the *same* vulnerable indirect branch — no attacker process and no aliasing branch required.

## Mechanism

!!! note "Why it works"
    Spectre-BTB (Spectre Variant 2) poisons the **Branch Target Buffer (BTB)**
    so the CPU mispredicts the *target* of an indirect branch and transiently
    executes at an attacker-chosen destination. Canella et al. organize all
    history-based Spectre variants along two axes (Figure 3 of the paper):

    - **Address space — SA vs CA.** Branch prediction buffers are "commonly
      indexed based on the virtual address of the branch instruction," so
      mistraining can happen **within the victim's own address space (SA)** or
      from "a different attacker-controlled process" **(CA)**.
    - **Location — IP vs OP.** Mistraining can use "the vulnerable branch itself
      (**in-place**)" or "a branch at a congruent virtual address
      (**out-of-place**)" — the latter exploiting the fact that only a *subset*
      of the virtual address is used in the prediction.

    **BTB-SA-IP** is the corner where both choices are the *self/same* option:
    the **victim process** repeatedly executes the **vulnerable indirect branch
    itself** with valid inputs, training the BTB toward a target the victim
    legitimately uses. Canella et al. state they are "the first to recognize that
    Spectre-BTB mistraining can also proceed by repeatedly executing the
    vulnerable indirect branch with valid inputs," abusing "the victim's own
    execution to mistrain the underlying branch target predictor."

!!! warning "Reduced attacker control"
    Because the branch destination is now "determined by the victim code and not
    under the direct control of the attacker," BTB-SA-IP **cannot offer the full
    power of arbitrary transient control-flow redirection** that classic
    cross-process Spectre-v2 provides. Instead it manifests as **speculative type
    confusion**: a C++ virtual call repeatedly invoked on a `TypeA` object can
    mistrain the predictor so that the *same* call site misspeculates into the
    `TypeA` method when finally invoked on a `TypeB` object.

## Walkthrough

The defining property is that *no separate trainer* exists — the victim trains
itself. Conceptually, an indirect call site that is dominated by one observed
target builds BTB state biasing future predictions to that target:

```c
// Conceptual: a polymorphic dispatch repeatedly seen with TypeA...
for (i = 0; i < N; i++)
    obj_a->vtable->handle(obj_a);   // BTB at this call site learns A::handle

// ...then invoked once with a TypeB object:
obj_b->vtable->handle(obj_b);       // architecturally B::handle,
                                    // but may transiently run A::handle
                                    // (speculative type confusion)
```

During the speculative window the wrong method body executes over `obj_b`'s
memory, potentially treating fields as a different type and feeding a transient
leak gadget (e.g. an out-of-bounds load whose address depends on a secret).

??? example "Mistraining-strategy matrix (Canella et al., Figure 3)"
    ```text
                         in-place (IP)             out-of-place (OP)
                         (same branch)             (congruent branch)
    same-addr (SA)   victim runs the victim    victim runs a congruent
    (intra-process)  branch  <-- THIS DOC      branch at aliasing vaddr

    cross-addr (CA)  attacker runs a "shadow"  attacker runs a congruent
    (cross-process)  branch at same vaddr      branch in another process
    ```
    BTB-SA-IP is the top-left cell: same address space, in-place.

## Detection

- Performance counters for **indirect-branch / BTB mispredictions** (e.g. the
  `BR_MISP_*` family on Intel) spike when a call site's observed target diverges
  from the architectural one.
- Code-level review for indirect/virtual call sites whose target is
  *type-dependent* and where multiple object types reach the same site —
  the precondition for speculative type confusion.

## Mitigation

Canella et al. note that in-place mistraining within the victim domain "may
allow bypassing widely deployed mitigations that flush and/or partition the BTB
before entering the victim" — because the poisoning happens *after* the barrier,
inside the victim itself. Therefore controls that only address cross-domain
poisoning are insufficient here:

- **IBRS / enhanced IBRS** — restrict indirect branches in privileged code from
  being influenced by less-privileged code; eIBRS is the hardware Spectre-BTB
  defense on newer Intel parts.
- **IBPB** — flushes the BTB at a domain switch so prior code cannot affect later
  predictions. Useful against cross-domain poisoning, but does **not** stop the
  victim from training *itself* in-place.
- **STIBP** — prevents BTB sharing across SMT siblings (again a cross-thread, not
  intra-victim, control).
- **retpoline** — converts indirect branches into a `ret`-based construct that
  speculates into a benign loop, eliminating BTB-driven target prediction at the
  protected site entirely.

## References

- [Canella et al., "A Systematic Evaluation of Transient Execution Attacks and Defenses" (USENIX Security 2019)](https://www.usenix.org/conference/usenixsecurity19/presentation/canella)
- [arXiv:1811.05441 (extended version)](https://arxiv.org/abs/1811.05441)
- See also: [Spectre overview](spectre.md), [Spectre-BTB](spectre-btb.md)
