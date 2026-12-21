# Mayhem

> Steering Rowhammer bit flips into *register* and *stack* variables so a victim's transient program state — not just persistent data — is corrupted.

## Mechanism

!!! note
    Classic Rowhammer exploits flip bits in long-lived data structures (page-table
    entries, RSA keys at rest). Mayhem observes that values held in CPU registers
    are not permanently safe: the calling convention and signal delivery routinely
    *spill* register contents onto the thread's stack, where they reside in DRAM and
    become hammerable like any other byte. The invariant Mayhem relies on is that a
    callee-saved register pushed across a function call, or a register set spilled
    into a `ucontext`/`sigcontext` by signal delivery, sits at a predictable stack
    offset for a measurable window. If the attacker has profiled a DRAM cell that
    flips deterministically and has groomed the victim's stack so the target
    variable lands on that cell, a flip during the spill window corrupts the value
    the victim later reloads.

The hard part is *synchronization*: the flip must land while the value is in DRAM
and before it is reloaded. Mayhem uses a "blocking window" — it forces the victim
to stall (e.g. on a blocking syscall) so the spilled value stays in memory long
enough to hammer. The authors (Adiletta, Tol, Sunar, et al., ASIACCS 2024) chain
this into end-to-end attacks: bypassing `sudo` / SSH authentication checks and
faulting an OpenSSL ECDSA signature computation to recover the key.

## Walkthrough

The attack composition (from the paper) has four conceptual stages. Memory
templating and physical placement reuse the standard Rowhammer toolchain; the
novel work is locating the spill and timing the flip.

```text
1. Template DRAM            -> find a cell with a reproducible 1->0 (or 0->1) flip
2. Massage victim stack     -> arrange the target stack slot onto that cell
3. Open a blocking window   -> stall the victim so the spilled register persists
4. Hammer aggressor rows    -> flip the spilled value; victim reloads corrupt data
```

A spilled comparison result is the canonical target. Conceptually, an
authentication check compiles to something like:

```c
int authed = verify(password);   // result lives in a register
some_blocking_call();            // register spilled to stack, value in DRAM
if (authed) grant_root();        // reloaded after the window
```

Flipping the spilled `authed` from 0 to non-zero during the blocking window turns
a failed check into a success. The paper reports working bypasses of `sudo` and
SSH public-key authentication and an OpenSSL signature fault, demonstrating that
register/stack variables are a practical Rowhammer target.

## Mitigation

- Any defense that prevents the underlying bit flips (ECC with refresh-aware
  scrubbing, TRR/PRAC, guard rows) blocks Mayhem.
- Reducing attacker control over physical placement (domain-aware allocation)
  raises the cost of stage 2.
- Recomputing rather than caching security-critical decisions, and avoiding long
  spills of sensitive values across blocking calls, shrinks the window.

## References

- [Mayhem: Targeted Corruption of Register and Stack Variables (arXiv:2309.02545)](https://arxiv.org/abs/2309.02545)
- [Mayhem (author-hosted PDF)](https://andrewadiletta.org/documents/mayhem.pdf)
- [ASIACCS 2024 proceedings entry](https://dl.acm.org/doi/abs/10.1145/3634737.3637638)
