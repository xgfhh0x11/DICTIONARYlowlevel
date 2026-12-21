# Control-Flow Bending (CFB)

> Attacks where every individual transfer is a valid CFG edge but the overall trace corresponds to no feasible benign run; proves even fully-precise static CFI is broken without a shadow stack.

## Mechanism

!!! note
    Carlini et al. (USENIX Security 2015) define **fully-precise static CFI** as
    the best achievable stateless policy: a branch is allowed iff *some* benign
    execution makes that same transfer. Control-flow bending generalizes
    non-control-data attacks — each transfer stays inside the valid CFG, but the
    trace is infeasible benignly. Without a shadow stack, the attacker uses a
    **dispatcher function**: any function that, given attacker-controlled
    arguments, can overwrite its own return address (a write-what-where). Since
    CFI-without-shadow-stack permits returning to any caller in the static return
    set, a dispatcher can return almost anywhere, letting the attacker traverse
    the CFG at will. libc dispatchers include `memcpy()` and `printf()` (via
    `%n`).

This is why **CFI without return-address integrity is broken** — a shadow stack
is *necessary* (it removed arbitrary-code-execution capability in 3 of 6
case-study binaries).

## Walkthrough

**printf-oriented programming** — even *with* a shadow stack, one
attacker-controlled `printf()` is Turing-complete. The paper's conditional-write
primitive:

```text
format: "%s%hhnQ%*d%n"
args  : (C, S, X-2, 0, T)
```

The `%s`/`%hhn` portion is gated by a control byte; the final `%n` writes the
running output-byte count `X` to target address `T`. Appendix B composes such
calls into logic gates for full Turing-completeness; it worked against all but
one tested binary (the exception had rewritten its own `printf`).

Distinct from classic ROP: CFB chains *whole legitimate functions* via valid
call/return edges rather than mid-function gadgets ending in `ret`, so it
conforms to the CFG by construction. See
[printf-oriented programming](printf-oriented-programming.md).

## Mitigation

Deploy a protected **shadow stack** — necessary, though not sufficient
(printf-oriented programming survives it). Restrict variadic/format-capable
functions. The authors conclude fully-precise static CFI is "neither completely
broken nor totally secure." Contrast [Control Jujutsu](control-jujutsu.md),
which attacks the *imprecision* of real analysis rather than a perfect CFG; see
also hardware backstops [Intel CET shadow stack](intel-cet-shadow-stack.md).

## References

- [Control-Flow Bending: On the Effectiveness of Control-Flow Integrity (Carlini et al., USENIX Security 2015)](https://www.usenix.org/system/files/conference/usenixsecurity15/sec15-paper-carlini.pdf)
- [Authors' mirror PDF](https://nebelwelt.net/files/15SEC.pdf)
