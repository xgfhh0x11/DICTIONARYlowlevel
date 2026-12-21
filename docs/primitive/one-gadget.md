# one_gadget

> A single libc address that, when reached as an execution target, spawns `execve("/bin/sh", NULL, NULL)` provided a small set of register/memory constraints already hold — found automatically by david942j's `one_gadget` tool.

## Mechanism

!!! note
    Glibc contains short instruction sequences — typically inside helpers such as
    `exec*`/`do_system` paths — that load the constants for `execve("/bin/sh", NULL, NULL)`
    and issue the syscall. A **one-gadget** (a.k.a. *magic gadget* / *one-shot gadget*) is the
    single address at which jumping straight into such a sequence yields a shell **without any
    ROP chain**, *if and only if* the CPU/memory state at that moment already satisfies the
    gadget's preconditions (its **constraints**). The security relevance is that any primitive
    which can redirect control flow to one chosen libc address — a GOT/function-pointer
    overwrite, a corrupted return address, a hijacked hook — can become full code execution in
    one step, collapsing the usual multi-stage argument-setup problem into a single write.

## Walkthrough

High-level usage and idea:

1. **Locate gadgets.** Point the tool at the target libc; it uses symbolic execution to find
   addresses that reach `execve("/bin/sh",...)` and reports each with its constraints.
   ```text
   $ one_gadget ./libc.so.6
   0x........ execve("/bin/sh", rsp+0x..., environ)
   constraints:
     [rsp+0x..] == NULL || ...
     rsp & 0xf == 0   # stack alignment
   ```
2. **Pick by satisfiable constraints.** Each gadget lists requirements like a register holding
   `NULL`, a pointer being a valid `argv`/`envp`, or `rsp & 0xf == 0`. Choose the one whose
   constraints already match the corruption state.
3. **Redirect control to the chosen address.** Use the available primitive (return-address
   overwrite, [got-overwrite.md](got-overwrite.md), [function-pointer-overwrite.md](function-pointer-overwrite.md),
   or a hijacked hook) to transfer control to the gadget address.

!!! warning
    One-gadgets are libc-build-specific (offsets differ per version/distro) and are
    *constraint-gated*: a wrong-state jump simply crashes. When no gadget's constraints hold,
    attackers fall back to argument-setup chains such as [ret2libc.md](ret2libc.md) /
    [setcontext-magic-gadget-pivot.md](setcontext-magic-gadget-pivot.md).

??? example "Why it works without a chain"
    The gadget is *already inside* a code path that sets up the `execve` arguments; the
    attacker only needs control to *land there*, not to build the arguments themselves.

## Detection

- Process-execution telemetry: a network/parser service suddenly spawning `/bin/sh` (EDR
  `execve` of a shell with a parent that should never fork one) is a high-signal anomaly.
- Control-flow-integrity / shadow-stack faults, or crashes that resolve into libc interior
  addresses, indicate attempted one-shot redirection.
- Repeated SIGSEGVs at constant libc offsets across a fleet suggest constraint-mismatch
  attempts before a successful hit.

## Mitigation

- Enable Control-Flow Integrity (CET/IBT, Clang CFI) and shadow stacks so indirect jumps to
  arbitrary libc interiors are rejected.
- Full RELRO + non-writable GOT and pointer mangling for hooks remove the writable
  control-flow targets that feed a one-gadget.
- ASLR/PIE raise the cost of knowing the gadget's runtime address; keep libc current so known
  offsets shift.
- Seccomp/`execve` allow-listing prevents the shell spawn even if control is hijacked.

## References

- [david942j/one_gadget — GitHub](https://github.com/david942j/one_gadget)
- [The one-gadget in glibc — david942j's blog](https://david942j.blogspot.com/2017/02/project-one-gadget-in-glibc.html)
