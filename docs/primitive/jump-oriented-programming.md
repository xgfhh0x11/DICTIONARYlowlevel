# Jump-Oriented Programming (JOP)

> A code-reuse technique that chains gadgets ending in indirect *jumps* instead of `ret`, using a dispatcher gadget and a dispatch table to drive execution — removing all reliance on the stack and the return address.

## Mechanism

!!! note "Invariant: control flow is sequenced by a dispatcher + dispatch table, not by the call stack"
    Bletsch, Jiang, Freeh & Liang (ASIACCS 2011) introduce JOP as a code-reuse attack that, in
    their words, "eliminates the reliance on the stack and `ret` instructions" found in
    [return-oriented programming](return-oriented-programming.md). In ROP, the stack pointer
    *is* the virtual program counter: each gadget ends in `ret`, which pops the next gadget
    address off the stack. JOP breaks that dependency. Functional gadgets end in an **indirect
    jump** rather than `ret`, and a single **dispatcher gadget** plays the role of the program
    counter: it holds a pointer into a **dispatch table** of gadget addresses, advances that
    pointer, and jumps to the next functional gadget. Each functional gadget, when finished,
    jumps *back* to the dispatcher, which advances again. The "PC" is now an attacker-chosen
    register and table, so defenses that watch the stack or count `ret`s (the original
    motivation for many anti-ROP checks) do not see it.

## Walkthrough

The two gadget roles, per the paper:

- **Functional gadget** — does the real work (load a value, add, store, syscall setup). It must
  end with an indirect branch that transfers control back to the dispatcher rather than `ret`.
- **Dispatcher gadget** — maintains a pointer (a "virtual program counter") into the dispatch
  table, advances it by a fixed stride, and jumps to the functional gadget it now points at.

A dispatcher must compute the next gadget address from internal state and branch to it. A
schematic x86 dispatcher that walks a table at `[edx]`, advancing one slot each cycle:

```asm
; dispatcher (schematic): edx = virtual PC into the dispatch table
add  edx, 4          ; advance to next functional-gadget pointer
jmp  dword ptr [edx] ; transfer control to the next functional gadget
```

A functional gadget then ends not in `ret` but in an indirect jump returning control to the
dispatcher, e.g. through a register or pointer the dispatcher cycle has set up:

```asm
; functional gadget (schematic): do work, then jump back to the dispatcher
...                  ; e.g. pop/add/mov performing the actual computation
jmp  dword ptr [esi] ; return to dispatcher (esi -> dispatcher address)
```

!!! warning "These two snippets are schematic, not gadgets lifted from a specific libc build"
    The paper demonstrated practical JOP against GNU libc, but real dispatcher/functional
    gadgets are *found*, not written — their exact instructions and the register used as the
    virtual PC depend entirely on the target binary. Use a gadget finder (e.g. a JOP-aware
    tool such as JOP ROCKET, or `ropper --jop`) to enumerate candidate dispatcher and
    indirect-jump gadgets in the actual image. Do not copy these mnemonics as if they exist
    in your target.

The dispatch table is a contiguous list of pointers to functional gadgets (plus any inline data
the gadgets consume). Because the dispatcher reads the *next* entry each cycle and the functional
gadgets loop back to it, the table — not the stack — encodes the program. This is what lets JOP
run with a non-executable stack and without ever issuing a `ret`.

??? example "Why JOP matters defensively (DEP / anti-ROP context)"
    JOP is significant because it bypasses DEP/NX (it reuses existing executable code, like ROP)
    while *also* sidestepping defenses specifically built around `ret`:

    - return-address integrity checks / shadow stacks that validate `ret` targets
    - `ret`-frequency heuristics (e.g. detecting many short gadgets each ending in `ret`)
    - some early CFI implementations that constrained returns but not indirect jumps/calls

    Coarse-grained CFI that constrains indirect-branch *targets* to valid function entries, and
    hardware features such as Intel CET's indirect-branch tracking (ENDBRANCH), are the classes
    of defense aimed at the indirect-jump dispatch that JOP depends on. JOP is closely related
    to [call-oriented programming](call-oriented-programming.md) (gadgets ending in indirect
    `call`) and is often combined with a [stack pivot](stack-pivot.md) when transitioning from
    an initial ROP-style foothold.

## Detection

- CFI / indirect-branch target validation: flag indirect `jmp`/`call` to non-function-entry
  addresses; Intel CET ENDBRANCH catches branches to instructions lacking an `endbr` landing pad.
- Behavioral monitors for high-frequency indirect branches into mid-function code (the
  "dispatcher loop" signature).

## Mitigation

- Fine-grained CFI restricting indirect-branch targets to legitimate destinations.
- Hardware indirect-branch tracking (Intel CET IBT, ARM BTI).
- ASLR + DEP raise the bar but do not stop JOP alone — it is a code-reuse, not code-injection,
  attack.

## References

- [Jump-Oriented Programming: A New Class of Code-Reuse Attack — Bletsch, Jiang, Freeh, Liang, ASIACCS 2011 (DOI 10.1145/1966913.1966919)](https://doi.org/10.1145/1966913.1966919) — ACM
- [Scholars@Duke: Jump-oriented programming (abstract)](https://scholars.duke.edu/individual/pub1101774) — Duke University
