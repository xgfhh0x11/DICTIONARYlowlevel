# JOP under IBT-disabled userspace

> Jump-Oriented Programming chains functional gadgets via indirect `jmp`/`call` and a dispatcher gadget instead of `ret`, so it never trips a shadow stack — and it stays fully viable wherever CET Indirect Branch Tracking (IBT) is disabled or absent in userspace.

## Mechanism

!!! note "Why it works"
    CET splits control-flow integrity into two halves: the **shadow stack** protects
    **backward edges** (`RET`), and **IBT** protects **forward edges** (indirect
    `JMP`/`CALL`) by requiring every indirect target to begin with `ENDBR64`. JOP
    lives in the gap: it uses *only forward edges*, and on platforms where IBT is off
    that forward edge is unconstrained.

    - In Jump-Oriented Programming (Bletsch, Jiang, Freeh & Liang, ASIACCS 2011) the
      attacker abandons the stack and `RET` entirely. **Functional gadgets** —
      sequences that do the real work — end not in `ret` but in an **indirect
      `jmp`/`call`**.
    - Control is sequenced by a **dispatcher gadget**: it advances a virtual program
      counter through a **dispatch table** of gadget addresses and jumps to the next
      one. A classic form is `add edx, 4; jmp dword ptr [edx]` — bump the table
      pointer, jump to the next functional gadget, which returns control to the
      dispatcher with its own indirect jump.
    - Because no `RET` ever executes, the **shadow stack is never consulted**: there
      is no return-address mismatch to detect. A CET shadow stack (user or supervisor)
      does nothing against a pure-JOP chain.
    - The forward edge is only checked if **IBT is enabled**. In Linux, IBT is enabled
      for the kernel but **not for userspace processes** (backward-compat with
      non-`ENDBR` binaries), so userspace indirect jumps are unrestricted. Even where
      IBT *is* on, functions begin with `endbr64`, so a dispatcher that jumps to
      function entry points (or any `endbr64`-prefixed location) still passes the IBT
      check — coarse-grained IBT does not pin *which* valid target each call site may
      reach.

    Invariant: *a shadow stack constrains only what `RET` reads.* JOP never returns,
    so the only thing standing between it and execution is forward-edge CFI — and on
    IBT-disabled userspace there is none.

## Walkthrough

**1. Verify the forward edge is unprotected.** A userspace binary built with
`-fcf-protection` carries `endbr64` markers, but the *process* runs with IBT off
unless the platform enforces it:

```text
$ readelf -n ./target | grep -a IBT
      Properties: x86 feature: IBT, SHSTK
$ objdump -d ./target | grep -m1 endbr64
  1149:  f3 0f 1e fa    endbr64        ; valid indirect-branch landing pad
```

The GNU-property note says the binary *supports* IBT; whether it is *enforced* is a
runtime/kernel decision, and userspace IBT is generally not enabled.

**2. Stage the dispatch table and a dispatcher gadget.** The dispatcher walks the
table and hands off to each functional gadget:

```text
; dispatcher gadget (advance virtual PC, jump to next gadget)
add  edx, 4
jmp  dword ptr [edx]      ; edx -> dispatch table of functional-gadget addresses

; a functional gadget ends in an indirect branch back to control
pop  eax
jmp  dword ptr [esi]      ; returns flow to the dispatcher, not via RET
```

**3. Why the shadow stack stays silent.** The chain executes `jmp`/`call` only; no
`RET` is issued, so no shadow-stack comparison occurs and no #CP fault fires. The
attack succeeds even with user shadow stack fully enabled.

!!! warning "What actually stops JOP"
    Only **forward-edge CFI** stops this: enabling **IBT** (so indirect branches must
    target `ENDBR64`), and ideally *fine-grained* CFI that restricts each call site
    to its legitimate target set —
    [FineIBT](fineibt.md), [Clang CFI](clang-cfi.md), or
    [kernel CFI](kernel-control-flow-integrity.md). Coarse IBT alone still permits
    jumping to any `endbr64`, so JOP/COOP-style reuse of valid entry points can
    survive it.

## Detection

Runtime monitors flag JOP by the statistical signature of frequent indirect jumps
to gadget-sized sequences and a recurring dispatcher (e.g. JOP-alarm-style anomaly
detection), since legitimate code rarely strings together many short indirect-jump
fragments.

## Mitigation

(*Residual risk / what stops it.*) Enable and enforce IBT in userspace; pair it with
fine-grained forward-edge CFI ([FineIBT](fineibt.md), [Clang CFI](clang-cfi.md)) so
the dispatcher cannot freely chain `endbr64` targets. Shadow stacks
([Intel CET shadow stack](intel-cet-shadow-stack.md)) are necessary for ROP but
**insufficient** against JOP on their own.

## References

- Tyler Bletsch, Xuxian Jiang, Vince W. Freeh, Zhenkai Liang. *Jump-Oriented
  Programming: A New Class of Code-Reuse Attack* (ASIACCS 2011). —
  <https://www.comp.nus.edu.sg/~liangzk/papers/asiaccs11.pdf>
- nsg650. *Out of control* (JOP under disabled userspace IBT, CET notes). —
  <https://nsg650.github.io/blogs/22-4-2025.html>
- Wikipedia. *Indirect branch tracking.* —
  <https://en.wikipedia.org/wiki/Indirect_branch_tracking>
