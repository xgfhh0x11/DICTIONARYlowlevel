# ARM Pointer Authentication

> Armv8.3 cryptographic CFI: sign pointers (return addresses, code/data pointers) with a keyed PAC stored in unused high bits, and authenticate before use — a corrupted pointer fails the check and faults on dereference.

## Mechanism

!!! note "Why it works"
    A 64-bit virtual address uses far fewer than 64 bits, so the **upper bits of a
    pointer are spare**. PAC stuffs a keyed cryptographic signature into those
    bits. To forge a usable pointer an attacker would have to produce the correct
    PAC for the value — without the secret key, infeasible.

    - `PAC*` computes a PAC over (pointer value, a 64-bit **context/tweak**, a
      128-bit secret **key**) and writes it into the pointer's unused bits.
    - `AUT*` recomputes and verifies the PAC, stripping it on success.
    - On failure the hardware does **not** branch; "an error code is placed in the
      pointer's extension bits so that a fault is triggered if the pointer is
      dereferenced" — the corrupted high bits make the address non-canonical, so
      using it raises a **translation fault**.

    The cipher is **QARMA** (QARMA-64: 128-bit key, the 64-bit pointer as
    plaintext, the 64-bit context as tweak); implementations may substitute
    another. Five keys exist: `APIAKey`, `APIBKey` (instruction pointers),
    `APDAKey`, `APDBKey` (data pointers), `APGAKey` (generic signing of arbitrary
    data). The standard `pac-ret` ABI signs the **return address** in the prologue
    with SP as context and authenticates in the epilogue.

    Invariant: *only code holding the key can mint a pointer that authenticates*,
    so ROP/JOP, which substitute attacker addresses, fail at the `AUT*`.

## Walkthrough

**1. Build with return-address signing.**

```text
$ clang --target=aarch64-linux-gnu -mbranch-protection=pac-ret -c f.c
# or: gcc -mbranch-protection=pac-ret
```

**2. The prologue/epilogue gain PAC instructions.** Using the A instruction key
with SP as context:

```text
foo:
    paciasp                 ; sign LR with APIAKey, context = SP
    stp   x29, x30, [sp,#-16]!
    ...
    ldp   x29, x30, [sp],#16
    autiasp                 ; authenticate LR; corrupted -> poisoned pointer
    ret                     ; ret to a non-canonical addr -> translation fault
```

(`PACIBSP`/`AUTIBSP` use the B key; `XPACI` strips a PAC; `RETAB`, `BLRAA`, etc.
fold auth into the branch.)

**3. Observe the bypass attempt fault.** Overwrite the saved LR on the stack;
after `autiasp` the value's top bits are poisoned, so `ret` jumps to an invalid
address → SIGSEGV, rather than to the attacker's gadget.

!!! warning "Keys, oracles, and reuse"
    PAC's strength is the secrecy of the key and uniqueness of the context. If a
    valid (pointer, PAC) pair can be **reused** in a different context, or if code
    can be coerced into signing attacker data and revealing the result
    (signing oracle), CFI can be bypassed without
    knowing the key. Same-context pointer swaps (e.g. two return sites both signed
    with SP) are a known weakness.

## Mitigation

(*Residual risk.*) PAC does not authenticate *which* signed pointer is used, only
that *a* validly signed one is — enabling reuse attacks. It pairs with
[BTI](arm-branch-target-identification.md) (as `pac-ret+bti`) so the forward edge
is covered too.

## References

- Project Zero. *Examining Pointer Authentication on the iPhone XS.* —
  <https://projectzero.google/2019/02/examining-pointer-authentication-on.html>
- Arm Community. *Enabling PAC and BTI on AArch64 for Linux.* —
  <https://developer.arm.com/community/arm-community-blogs/b/architectures-and-processors-blog/posts/enabling-pac-and-bti-on-aarch64>
