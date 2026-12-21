# Out Of Control (CS/EP gadget CFI bypass)

> Goktas et al. (IEEE S&P 2014) show that coarse-grained CFI leaves enough policy-compliant gadgets — Call-Site (CS) and Entry-Point (EP) gadgets — to build a Turing-complete attack that bypasses CFI and the behavioral heuristics of kBouncer/ROPecker.

## Mechanism

!!! note
    Coarse-grained CFI relaxes the ideal CFG into two cheap rules: a **return**
    may target any **call-preceded** site (right after a `call`), and an
    **indirect call/jump** may target any **function entry point**. The "Out of
    Control" paper observes that these classes are still large — CFI blocks more
    than 98% of would-be targets, but the surviving 2% are enough. It defines two
    gadget types that *comply* with those rules:

    - **Call-Site (CS) gadgets** — a block of instructions located immediately
      after a `call` instruction and ending in a `ret`. Because it starts at a
      call-preceded address and ends in a return, it satisfies the
      return-targets-call-preceded-site rule and chains like a classic ROP
      gadget.
    - **Entry-Point (EP) gadgets** — a block starting at a function's entry
      point and ending in an indirect `call`/`jmp`. It satisfies the
      indirect-branch-targets-function-entry rule and is used to dispatch /
      chain between CS gadgets.

By combining CS and EP gadgets the authors assemble a **Turing-complete** gadget
set entirely from CFI-legal targets, defeating the *policy* without ever
violating it.

## Walkthrough

The attack also evades the **behavioral heuristics** that defenses such as
kBouncer and ROPecker layered on top of CFI:

```text
Heuristic                         How CS/EP gadgets evade it
--------------------------------  ------------------------------------------
ret must follow a call            CS gadgets are call-preceded by construction
"gadget chains are short"         use longer, function-like CS/EP gadgets
"N short gadgets in a row"        break the run with long EP-dispatched blocks
indirect branch -> function entry EP gadgets begin exactly at entry points
```

!!! warning
    The takeaway is structural: any CFI that only enforces *coarse equivalence
    classes* (one class for "valid return targets", one for "valid indirect-call
    targets") is bypassable, because the classes are too large. This is the
    empirical motivation for **fine-grained** forward-edge CFI and for
    **shadow-stack** backward-edge protection, which constrain returns to the
    actual caller rather than any call-preceded site.

??? example "Reported evaluation"
    The paper evaluates against coarse-grained CFI schemes and heuristic
    defenses of the era (e.g. CCFIR, bin-CFI, kBouncer, ROPecker) and
    demonstrates a working exploit built solely from CS/EP gadgets, showing the
    >98%-blocked figure still leaves a practically exploitable residue.

## Mitigation

- **Shadow stacks** (e.g. [Intel CET shadow stack](intel-cet-shadow-stack.md))
  break CS gadgets by requiring a return to match the *real* caller, not any
  call-preceded address.
- **Fine-grained forward CFI** (e.g. [Clang CFI](clang-cfi.md),
  [RAP](pax-grsecurity-rap.md)) shrinks the indirect-call target set far below
  "every function entry", squeezing out EP gadgets.
- Coarse hardware IBT alone is insufficient; see the
  [CET call-site reuse kernel writeup](out-of-control-call-site-reuse-out-of-control-kernel-writeup.md)
  for how the same idea applies against Intel CET.

## References

- [Out Of Control: Overcoming Control-Flow Integrity (Goktas, Athanasopoulos, Bos, Portokalidis — IEEE S&P 2014, PDF)](https://www.ieee-security.org/TC/SP2014/papers/OutOfControl_c_OvercomingControl-FlowIntegrity.pdf)
- [Out of Control — Semantic Scholar](https://www.semanticscholar.org/paper/Out-of-Control:-Overcoming-Control-Flow-Integrity-G%C3%B6ktas-Athanasopoulos/dbbdd8fbf65f87107690a160a0d297f04fcc440d)
