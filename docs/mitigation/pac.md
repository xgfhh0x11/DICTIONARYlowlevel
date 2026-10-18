# PAC (arm64e Pointer Authentication)

> Apple's arm64e use of Armv8.3 Pointer Authentication: return addresses and function/data pointers are signed with a keyed cryptographic code (PAC) stored in a pointer's unused upper bits, and authenticated before use — so a corrupted pointer faults instead of redirecting control flow.

## Mechanism

!!! note "Why the boundary holds"
    A 64-bit virtual address uses far fewer than 64 bits, leaving spare **upper
    bits**. PAC fills them with a keyed signature over the pointer value and a
    64-bit **context/modifier**. To forge a usable pointer an attacker must produce
    the correct PAC — infeasible without the secret key.

    - `PAC*` (e.g. `PACIA`, `PACDA`) signs; `AUT*` (e.g. `AUTIA`) authenticates and
      strips the PAC; `XPAC*` strips without checking. Combined branch/return/load
      variants (`BLRA*`, `RETA*`, `LDRA*`) fold auth into the operation.
    - Five 128-bit keys: instruction keys **APIAKey/APIBKey**, data keys
      **APDAKey/APDBKey**, and the generic **APGAKey**.
    - On authentication failure the hardware does **not** branch — it poisons the
      pointer's extension bits so the next dereference raises a **translation
      fault** (a crash, not a jump to attacker code).

    Apple's arm64e hardens the reference design: **keys are re-randomized every
    boot** (so a leak doesn't persist), **userspace and kernel use distinct keys**
    despite sharing the architectural registers, and different keys produce
    unrelated outputs to block key-substitution. The invariant: *only code holding
    the key can mint a pointer that authenticates*, so ROP
    / JOP substituting attacker addresses fail at the `AUT*`.

## Walkthrough

High-level, from the public Project Zero analysis — no working forgery.

**1. Pointers are signed at definition, authed at use.** A return address is
signed in the prologue and authenticated in the epilogue:

```text
foo:
    paciasp                 ; sign LR with APIAKey, context = SP
    ...                     ; (function body)
    autiasp                 ; authenticate LR; corrupted -> poisoned pointer
    ret                     ; ret to non-canonical addr -> translation fault
```

**2. Forgery requires the key — or an oracle.** Because the key is secret and
per-boot, an attacker cannot compute a PAC offline.

**3. Bypass attempts target the *plumbing*, not the cipher.** Project Zero's iPhone
XS work showed the realistic attacks are **signing gadgets** (code that signs an
attacker-influenced pointer and writes it back, i.e. a
signing oracle) and **pointer reuse** (a validly
signed pointer swapped where a different one is expected, since PAC checks only
that *a* valid signature exists, not *which* pointer).

??? example "Why PAC still raises the bar"
    Even where bypassed, the attacker needed a *signing gadget* or an oracle —
    things that are "easy to patch via software." Apple shipped exactly such fixes
    (e.g. tightening an `AUTIA`/`PACIZA` interaction) without a cryptographic break.

!!! warning "Keys, oracles, and reuse"
    PAC's strength is key secrecy and context uniqueness. If a (pointer, PAC) pair
    can be **reused** in another context, or code can be coerced into signing
    attacker data and revealing the result, control-flow integrity can fall without
    knowing the key. Speculative attacks such as
    PACMAN can also turn the `AUT*` check into a guess-verification
    oracle. Same-context pointer swaps are a known weakness.

## Detection

- **PAC authentication faults.** Crashes on `AUT*`/`RETA*` (jump to a poisoned,
  non-canonical address) are high-signal evidence of control-flow tampering — treat
  as security events, not generic SIGSEGVs.
- **Signing-gadget hits.** Repeated invocation of a function known to sign-and-
  store pointers, especially with attacker-influenced inputs, suggests oracle
  abuse.
- **Speculative-probe patterns** (tight loops repeatedly authenticating guessed
  pointers) can indicate a PACMAN-style attack.
- **Unexpected key state changes** (e.g. PAC disabled via control registers) on a
  device that should enforce arm64e.

## Mitigation

PAC *is* the mitigation; deployment and limits:

- **Build with branch protection.** Compile with `-mbranch-protection=pac-ret`
  (or `pac-ret+bti`) so return addresses are signed; arm64e extends signing to many
  data/function pointers.
- **Sign with tight, unique contexts.** Use distinct modifiers per pointer class so
  a signed pointer cannot be reused elsewhere; never expose generic signing of
  attacker-controlled data.
- **Patch signing gadgets / oracles** as they're found — the practical attack
  surface is software, not the cipher.
- **Compose with other defenses:** [BTI](arm-branch-target-identification.md) for
  the forward edge, [MTE](memory-tagging-extension.md) for memory safety, and
  OS-level integrity ([operating-system-integrity-os-integrity-protections](operating-system-integrity-os-integrity-protections.md)).
- **Residual risk:** signing oracles, pointer reuse, unauthenticated pointers, and
  speculative oracles (PACMAN) remain.

## References

- [Project Zero — Examining Pointer Authentication on the iPhone XS](https://projectzero.google/2019/02/examining-pointer-authentication-on.html)
- [Arm — Enabling PAC and BTI on AArch64 for Linux](https://developer.arm.com/community/arm-community-blogs/b/architectures-and-processors-blog/posts/enabling-pac-and-bti-on-aarch64)
