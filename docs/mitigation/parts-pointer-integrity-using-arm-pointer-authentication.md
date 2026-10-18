# PARTS: Pointer Integrity using ARM Pointer Authentication

> An LLVM-based runtime-safety framework ("PAC it up") that signs code and data pointers with ARM Pointer Authentication using the pointer's static **type** as the PAC modifier, so a signed pointer can only be used as its correct type.

## Mechanism

!!! note "Why it works"
    ARMv8.3-A [Pointer Authentication](arm-pointer-authentication.md) can sign a
    pointer with a key and a **modifier**, and fault on use if the value was
    tampered. Used naively, every pointer shares one modifier, so an attacker can
    swap one signed pointer for another. PARTS narrows what a signed pointer is
    *allowed to be* by choosing the modifier carefully.

    PARTS uses a **type-ID** as the PA modifier: the pointer's static type
    (LLVM `ElementType`) is hashed into the modifier when the pointer is signed.
    The invariant becomes *a pointer signed for type T authenticates only as
    type T*. This delivers a form of pointer integrity:

    - **Code pointers** (function pointers, return addresses) are signed so
      forward- and backward-edge control flow can only target the intended kind
      of pointer — raising the bar against
      ROP/JOP.
    - **Data pointers** are signed with their type-ID so an attacker cannot
      substitute a pointer of one type for another, blunting type-confusion and
      certain memory-corruption pivots.

    Because the type is baked into the modifier, lifting a validly signed
    `struct A *` and writing it where a `struct B *` is expected fails
    `AUTIA` — the recomputed modifier differs — even though both point into the
    same address space.

## Walkthrough

High-level, from the paper. PARTS is a compiler pass plus runtime that emits PA
instructions where pointers are stored/loaded.

**1. Sign at definition.** When a pointer of type *T* is produced, sign it with
the type-derived modifier:

```text
; x_mod = type_id(T)
PACIA  x_ptr, x_mod        ; bind signature to this pointer's type
```

**2. Authenticate at use.** Before dereference or indirect branch, verify
against the same type-ID:

```text
AUTIA  x_ptr, x_mod        ; wrong type / tampered -> poisoned pointer -> fault
```

**3. Type-mismatch substitution fails.** A pointer signed as one type cannot be
authenticated under another type's modifier, so cross-type reuse is
cryptographically rejected rather than silently dereferenced.

??? example "Type-ID vs. plain PAC"
    Plain `pac-ret` signs return addresses with a context like the stack
    pointer. PARTS generalizes this to *all* protected pointers and makes the
    modifier carry semantic meaning (the type), so the defense covers data
    pointers and limits which signed values are interchangeable.

## Detection

- **PAC authentication faults** at dereference or indirect-call sites indicate a
  type-mismatched or tampered pointer — i.e. an exploitation attempt caught by
  the seal; observed as `SIGSEGV`/`SIGILL` from the poisoned pointer.
- **Crash clustering** on indirect calls or specific data-structure accesses
  points to control-flow hijack or type-confusion attempts.
- **Repeated probing crashes** of a protected binary may indicate an attacker
  hunting a signing oracle before defeating
  signing.

## Mitigation

PARTS *is* the hardening — compile with the PARTS LLVM toolchain on ARMv8.3-A+
PA hardware to add type-bound pointer integrity.

- **Enable both code- and data-pointer protection** for the strongest coverage;
  reported overhead is reasonable (on the order of a few percent in the paper's
  evaluation).
- **Combine with complementary defenses.** Pair with
  [BTI](arm-branch-target-identification.md) for landing-pad enforcement and with
  a chained backward edge such as
  [PACStack](pacstack-an-authenticated-call-stack.md); for the tightest
  per-pointer binding see
  [PACTight](pactight-tightly-seal-your-sensitive-pointers-with-pac.md).

!!! warning "Known caveats"
    Type-ID modifiers still allow **reuse within the same type** — two pointers
    of the same type share a modifier and can be swapped. PARTS does not bind to
    location or object identity (that gap is what
    [PACTight](pactight-tightly-seal-your-sensitive-pointers-with-pac.md)
    addresses). Security depends on PA-key secrecy; speculative forgery
    (PACMAN) and leftover signing gadgets
    (PAC signing-gadget bypass) remain residual
    risks.

## References

- Liljestrand, Nyman, Wang, Perez, Ekberg, Asokan. *PAC it up: Towards Pointer
  Integrity using ARM Pointer Authentication.* USENIX Security 2019. —
  <https://www.usenix.org/conference/usenixsecurity19/presentation/liljestrand>
- PARTS / PAC it up paper (preprint, arXiv:1811.09189). —
  <https://arxiv.org/abs/1811.09189>
- Project page. — <https://pointer-authentication.github.io/>
