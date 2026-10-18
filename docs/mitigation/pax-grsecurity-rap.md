# PaX/grsecurity RAP

> RAP (Reuse Attack Protector) is grsecurity's compiler-based CFI: a type-hash check on every indirect call/jump (forward edge) plus a register-keyed XOR "encryption" of return addresses (backward edge), defeating ROP/JOP without dedicated hardware.

## Mechanism

!!! note "Why it works"
    Code-reuse attacks (ROP, JOP, COOP) hijack control flow by making an
    **indirect transfer** land somewhere the original program never intended:
    an overwritten return address, a corrupted function pointer, a fake vtable.
    The legitimate control-flow graph allows only a small set of targets at each
    such site. RAP enforces that graph at two edges.

    **Forward edge (indirect calls/jumps).** RAP derives, at compile time, a
    **type hash** from each function's signature and from each indirect call
    site's *expected* signature. It instruments the call site to compare the
    hash stored next to the target against the hash the site expects; a mismatch
    aborts. Because all the type information lives in a single compilation unit,
    RAP needs no whole-program link-time analysis. Granularity can be tightened
    by annotation — e.g. renaming a parameter type to a distinct
    `sensitive_string` splits two otherwise-identical signature classes without
    changing semantics.

    **Backward edge (returns).** On entry to a function RAP "encrypts" the
    address it will return to — *before* any code can corrupt the saved return
    address — using a secret key held in a **reserved CPU register**. On return,
    the instrumented epilogue decrypts and compares; a corrupted return address
    no longer matches. The key can be rotated frequently (per syscall in the
    kernel, per scheduler iteration) so a one-shot key leak has a short lifetime.

    The invariant: **every indirect branch must target a same-type function, and
    every return must reach the address recorded at entry under the secret key.**
    Both are deterministic and require no shadow-stack hardware or branch-target
    instructions.

## Walkthrough

RAP ships as a **GCC plugin** (part of the grsecurity/PaX patch and toolchain),
applicable to both the Linux kernel and userland binaries. You enable it through
the kernel hardening config and observe its instrumentation, rather than calling
it directly.

**1. Conceptual forward-edge instrumentation.** An indirect call through a
function pointer is wrapped with a type-hash comparison. Schematically:

```asm
    ; before calling *%rax, check the hash stored just before the target
    cmp    $RAP_HASH_foo_sig, -8(%rax)   ; expected call-site type hash
    jne    .Lrap_violation               ; abort on mismatch
    call   *%rax
```

The constant `RAP_HASH_foo_sig` is computed from the *call site's* declared
function-pointer type; the value at `-8(%rax)` is emitted by the compiler next
to every address-taken function of a matching type.

**2. Conceptual backward-edge instrumentation.** The prologue mixes the saved
return address with the per-context key in a reserved register; the epilogue
verifies it:

```asm
foo:
    ; prologue: "encrypt" return addr with key in reserved reg (e.g. %r12)
    xor    %r12, (%rsp)        ; conceptual: cookie return address
    ...
    ; epilogue: undo and verify before RET
    xor    %r12, (%rsp)
    cmp    saved_ret, (%rsp)   ; mismatch => corrupted => abort
    jne    .Lrap_violation
    ret
```

(The published RAP example uses a cookie value such as `0xaabbccdd` to
illustrate the entry-time store/compare of the return address.)

**3. A reuse attempt is stopped.** A stack overflow that overwrites the saved
return address with a gadget address produces a value that does **not** match the
register-keyed cookie, so the epilogue aborts before `ret` transfers control.
A corrupted function pointer that points at a wrong-type function fails the
forward-edge hash compare.

!!! warning "Type CFI is coarse where types collide"
    Forward-edge type CFI permits *any* function whose signature hash matches the
    call site. Many distinct functions can share a signature, so a sufficiently
    rich gadget set within one type class still allows constrained reuse. RAP's
    annotation mechanism narrows classes but cannot eliminate collisions.

## Mitigation

(*Residual risk / bypass.*) RAP's backward edge is **probabilistic** in the
sense that it relies on the secrecy of the key register: an attacker who leaks
the key (and the key has not yet rotated) can forge valid cookies for return
addresses. Frequent rekeying shrinks this window. The forward edge is limited by
type-hash collisions, leaving room for same-signature gadget chains and
data-only attacks that never violate the control-flow graph. Compare with
hardware backward-edge defenses such as
[Intel CET shadow stack](intel-cet-shadow-stack.md) and forward-edge
[Intel CET IBT](intel-cet-indirect-branch-tracking.md), and the type-CFI relative
[Clang CFI](clang-cfi.md) / [kernel CFI](kernel-control-flow-integrity.md).

## References

- grsecurity. *Frequently Asked Questions About RAP.* —
  <https://grsecurity.net/rap_faq>
- grsecurity. *RAP: Architecting against arbitrary code execution and code reuse (announcement).* —
  <https://grsecurity.net/rap_announce2>
- PaX Team. *RAP: RIP ROP (H2HC 2015).* —
  <https://pax.grsecurity.net/docs/PaXTeam-H2HC15-RAP-RIP-ROP.pdf>
- LWN.net. *The grsecurity "RAP" patch set.* —
  <https://lwn.net/Articles/713808/>
