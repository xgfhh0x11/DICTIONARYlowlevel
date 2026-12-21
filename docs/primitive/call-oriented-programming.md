# Call-Oriented Programming (COP)

> Chain gadgets that terminate in indirect CALL instructions (not RET), staying on CFG-legal call edges to bypass return-address defenses and coarse-grained CFI.

## Mechanism

!!! note
    Return-address defenses (shadow stacks, kBouncer/ROPGuard "call-preceded"
    checks) only constrain the **return** edge. Carlini et al. (USENIX 2015)
    note of a shadow stack that *"the attacker has very limited influence over
    return instructions … cannot cause return instructions to return to
    arbitrary other locations."* COP sidesteps this by driving control flow
    through **indirect calls**, which those defenses do not constrain. Davi et
    al. (USENIX 2014) show coarse-grained CFI only requires *"the return
    address points to an instruction that follows after a call instruction"*
    (any call-preceded site) and that *"the integrity of indirect call
    pointers is not validated."*

Two structural pieces make COP work:

- **Call-site gadgets** — sequences ending in an indirect `call` (e.g.
  `mov %esi,(%esp); call *%edi`) that invoke a target whose address comes from
  attacker-controlled memory/registers.
- **Dispatcher function** — Carlini's COP analogue of JOP's dispatcher gadget:
  *"a dispatcher function is one that can overwrite its own return address when
  given arguments supplied by an attacker."* Any function offering a
  write-what-where (`memcpy`, `printf` via `%n`, `strcat`) chains gadgets while
  every transfer stays a CFG-legal edge.

!!! warning
    COP evades return-address protection because it **never relies on a
    corrupted return edge** — chaining happens over indirect-call edges the
    defense leaves unmonitored or only coarsely checks. It is related to but
    distinct from JOP (indirect *jumps*) and COOP (C++ virtual calls).

## Walkthrough

The `memcpy`-as-dispatcher pattern (Carlini's invariant):

```text
// Attacker controls all args to a later call: memcpy(dst, src, n)
dst = &(memcpy's own return address on the stack);
src = attacker_buffer;     // holds the chosen "next location"
n   = sizeof(void*);
// memcpy() overwrites its own return address, then returns to an
// attacker-chosen call-preceded instruction => an allowed CFG edge.
```

Expected behavior (per Carlini): *"memcpy() will overwrite its own return
address and then return to some other location … If this other location is in
the valid CFG (i.e., an instruction following some call to memcpy()), then it
is an allowed edge and CFI will allow the return."* Iterating this — Davi's
**Call-Ret-Pair** gadgets over GOT-overwritten indirect calls — reaches
`execve`/`VirtualAlloc` without ever violating the coarse-grained
call-preceded policy, and without the return-address forgery a shadow stack
would catch. Builds on [ROP](return-oriented-programming.md) /
[JOP](jump-oriented-programming.md) gadget discovery.

## Detection

- Fine-grained / forward-edge CFI that validates indirect-call *targets*
  against the actual call signature breaks the call-site gadget chain.
- Indirect-branch tracking (Intel CET IBT) requires an `ENDBR` landing pad at
  every indirect-call target, removing most mid-function gadgets.

## Mitigation

- **Forward-edge CFI** (clang `-fsanitize=cfi`) + **CET IBT** constrain
  indirect-call destinations.
- Full RELRO removes the GOT-overwrite leg used to redirect indirect calls.
- Coarse-grained, call-preceded-only policies are insufficient — this is the
  paper's central point.

## References

- [On the Effectiveness of Control-Flow Integrity (Carlini et al., USENIX 2015)](https://www.usenix.org/system/files/conference/usenixsecurity15/sec15-paper-carlini.pdf)
- [Stitching the Gadgets: On the Ineffectiveness of Coarse-Grained CFI (Davi et al., USENIX 2014)](https://www.usenix.org/system/files/conference/usenixsecurity14/sec14-paper-davi.pdf)
- [Jump-Oriented Programming (Bletsch et al., AsiaCCS 2011)](https://www.comp.nus.edu.sg/~liangzk/papers/asiaccs11.pdf)
