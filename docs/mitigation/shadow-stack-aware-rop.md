# Shadow-Stack-Aware ROP (BOP under shadow stack)

> Data-only / block-oriented code reuse that stitches together whole basic blocks along valid control-flow paths, leaving return addresses intact so shadow stacks and CFI are never violated.

## Mechanism

!!! note
    A shadow stack (hardware or software) enforces one invariant: every
    `ret` returns to the address a matching `call` pushed. Classic ROP
    overwrites saved return addresses, so it violates that invariant and is
    caught. **Shadow-stack-aware code reuse simply does not touch return
    addresses.** Instead it corrupts *data* — heap/stack variables, flags,
    loop counters, function pointers — so the program's own legitimate
    control flow walks an attacker-chosen path. No edge taken violates CFI
    or the shadow stack, because every edge is one the program could have
    taken anyway.

    Block Oriented Programming (BOP), introduced by Ispoglou et al. at CCS
    2018, automates this. Its threat model assumes the target is protected
    by R^X (W^X), shadow stacks (or stack canaries), ASLR, and CFI, and
    that the attacker holds an **arbitrary memory-write primitive** (plus
    optionally a read primitive to defeat ASLR).

    The building blocks are not instruction-suffix gadgets but **basic
    blocks** along valid paths:

    - **Functional blocks** — basic blocks whose side effects implement one
      statement of the desired payload (e.g. set a register, perform a
      syscall).
    - **Dispatcher blocks** — connecting code paths that "bend" execution
      from one functional block to the next while satisfying the
      constraints (register/memory side effects) introduced along the way.

    Because every functional and dispatcher block is reached through the
    program's existing edges, forward-edge CFI sees only legal indirect
    targets within its equivalence classes, and the shadow stack sees only
    legitimately matched call/return pairs. The defenses are satisfied; the
    *computation* is attacker-defined. This is the data-only analogue of ROP:
    Turing-complete given enough chainable blocks.

## Walkthrough

BOPC (the BOP compiler) takes three inputs and emits a sequence of writes:

1. A payload written in **SPL** (a small C-like, Turing-complete language)
   that expresses the goal using virtual registers, e.g. an `execve`:

   ```c
   /* SPL-style payload sketch */
   void payload() {
       __r0 = "/bin/sh";   /* arg pointer   */
       __r1 = 0;           /* argv          */
       __r2 = 0;           /* envp          */
       __syscall(59, __r0, __r1, __r2);   /* execve */
   }
   ```

2. A **starting point** (e.g. an arbitrary-write location surfaced by a
   fuzzer crash).
3. The target binary, from which BOPC harvests candidate functional and
   dispatcher blocks.

BOPC then solves the mapping from SPL statements onto a chain of real basic
blocks. This mapping is **NP-hard** (the paper likens it to symbolic
execution): it starts by finding a satisfiable path between two functional
blocks, then iteratively extends the chain to three, four, five statements,
pruning infeasible paths and using heuristics to steer toward probable ones.

Conceptually the attacker's writes set up state so that:

```
[functional block A]  -> sets __r0     (no CFI/shadow-stack violation)
   \ dispatcher path satisfying side-effect constraints
[functional block B]  -> sets __r1
   \ dispatcher path ...
[functional block C]  -> performs syscall
```

The paper evaluates BOPC on 10 real programs with 13 SPL payloads against
known CVEs; the nginx case study synthesizes `execve`, loops, and
conditional branches purely by data corruption.

!!! warning
    No instruction in a successful BOP chain overwrites a return address or
    redirects an indirect branch outside its CFI-allowed target set. That is
    precisely why **neither a shadow stack nor forward-edge CFI raises an
    alarm** — they are not the right defenses against state-corruption /
    data-only attacks.

## Detection

Because control flow stays within legal edges, traditional CFI/shadow-stack
violation detectors stay silent. Detection must instead target the
*data-flow* anomaly: implausible values in security-relevant variables
(privilege flags, loop bounds, function pointers reaching atypical-but-legal
targets) or unusual block-sequence frequencies. Fine-grained data-flow
integrity (DFI) and pointer-validity schemes are the conceptual counter, not
return-address protection.

## Mitigation

Defenses that actually constrain this class:

- **Data-Flow Integrity / Code-Pointer Integrity.** Protecting sensitive
  pointers and data directly — see
  [code-pointer-integrity](code-pointer-integrity.md) — narrows what state
  an attacker can usefully corrupt.
- **Memory safety / tagging.** Catching the underlying write primitive with
  [arm-memory-tagging-extension](arm-memory-tagging-extension.md),
  [addresssanitizer](addresssanitizer.md)-style checks, or
  [cheri-capabilities](cheri-capabilities.md) removes the prerequisite
  arbitrary write.
- **Finer-grained CFI.** Tighter target sets
  ([clang-cfi](clang-cfi.md), [fineibt](fineibt.md)) shrink the supply of
  usable dispatcher edges, though they do not eliminate data-only attacks.

This note is a sibling to [block-oriented-programming](block-oriented-programming.md)
and the inverse of [shadowcallstack](shadowcallstack.md) /
[intel-cet-shadow-stack](intel-cet-shadow-stack.md), which it is designed to
sidestep.

## References

- [Block Oriented Programming: Automating Data-Only Attacks (arXiv:1805.04767)](https://arxiv.org/abs/1805.04767)
- [Automating data-only attacks through Block Oriented Programming (BOP) — nebelwelt.net](https://nebelwelt.net/blog/20181231-BOP.html)
- [Block Oriented Programming: Automating Data-Only Attacks (ACM CCS 2018)](https://dl.acm.org/doi/10.1145/3243734.3243739)
