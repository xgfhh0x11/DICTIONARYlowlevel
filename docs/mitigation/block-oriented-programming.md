# Block-Oriented Programming (BOP/BOPC)

> Automate data-only attacks by chaining whole basic blocks along valid execution paths from a single memory-write primitive, executing an attacker payload without ever violating CFI or shadow-stack policies.

## Mechanism

!!! note "Why it works"
    Control-flow integrity and shadow stacks constrain *where* execution may go:
    indirect branches must hit valid targets, returns must match the call stack.
    ROP/JOP break those rules and get caught. BOP doesn't break them — it stays
    **inside** the program's legitimate control-flow graph.

    The key shift is granularity: instead of short instruction-suffix gadgets,
    BOP uses **entire functional basic blocks** that already exist on valid paths.
    A payload is expressed in a small high-level language, **SPL** (Turing-complete,
    architecture-abstracted). The compiler, **BOPC**, takes an arbitrary
    **memory-write ("what-where") primitive** as input and searches for:

    - **functional blocks** — basic blocks that perform a needed computation
      (a move, an add, a syscall setup), and
    - **dispatcher blocks** — blocks that route execution from one functional
      block to the next without leaving valid CFG edges.

    BOPC stitches these into an execution *trace* and outputs the set of memory
    writes that must be planted so that, from the program's natural entry, the
    binary executes the attacker's SPL payload. Because every edge taken is one
    the CFI policy already permits, "it utilizes entire basic blocks as gadgets
    along valid execution paths in the program, i.e., without violating CFI or
    shadow stack policies." The invariant CFI relies on — *the attacker can only
    use control flow the policy forbids* — does not hold; data-only execution is
    Turing-complete.

## Walkthrough

BOPC operates on a target binary plus a write primitive:

```text
1. Write the desired behaviour in SPL (e.g. set up and invoke execve):
       __r0 = "/bin/sh";  __r1 = 0;  __r2 = 0;  execve(__r0, __r1, __r2);

2. Run BOPC against the target:
       bopc.py --binary ./target --spl payload.spl --entry <addr>
   It locates functional + dispatcher basic blocks and synthesizes a trace.

3. Output: a set of "what-where" memory writes — the memory state to install
   via the corruption primitive so that, when the program reaches the entry
   point, it walks the chosen blocks and realizes the SPL payload.
```

Expected result: with the prescribed memory contents written, the *unmodified*
control flow of the victim carries out the attacker's computation — a data-only
attack that passes CFI/shadow-stack checks.

!!! warning "Data-only attacks are the CFI residual"
    BOP/BOPC is the demonstration that fine-grained CFI and shadow stacks do **not**
    stop determined exploitation: an attacker who can write controlled data can
    reach a useful payload through legal paths. It complements rather than competes
    with ROP — it is what's left after the control-flow edges are locked down.

## Mitigation

(*What stops it.*) Memory-safety at the source (preventing the write primitive),
data-flow integrity / fine-grained data isolation, and reducing exploitable
block reachability. CFI and shadow stacks alone are insufficient against
block-oriented, data-only attacks.

## References

- Ispoglou, AlBassam, Jaeger, Payer. *Block Oriented Programming: Automating
  Data-Only Attacks.* CCS 2018. — <https://arxiv.org/abs/1805.04767>
- HexHive. *BOPC — Block Oriented Programming Compiler.* —
  <https://github.com/HexHive/BOPC>
