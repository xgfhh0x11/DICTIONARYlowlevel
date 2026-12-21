# PAC Signing-Oracle Reuse

> A bug-class note on bypassing ARM Pointer Authentication by reusing valid signed pointers — or by building a microarchitectural oracle that distinguishes correct from incorrect PACs — rather than by forging a signature.

## Mechanism

!!! note
    ARM Pointer Authentication (ARMv8.3-A) stores a **pointer authentication
    code (PAC)** — described by the PARTS authors as *"a tweakable MAC that can
    be squeezed into the unused high-order bits of a pointer"* — in the spare
    high bits of a 64-bit pointer. The PAC is computed (QARMA on early
    implementations) from three inputs: the pointer value, a per-key secret
    register the attacker cannot read, and a **modifier** (a.k.a. context/tweak,
    e.g. the SP for a return address). `pac*` instructions sign; `aut*`
    instructions verify and strip. The security invariant is **freshness +
    context binding**: a PAC is only meaningful for *this* pointer value under
    *this* modifier. The published weakness is that PA does **not** guarantee
    uniqueness across uses. If an attacker can obtain a pointer that was already
    signed under a modifier that matches the use site, they can **reuse** it
    verbatim — no key, no forgery. As the Aalto SSG write-up puts it: *"if an
    attacker can use a memory vulnerability to read from the program's memory,
    then they can obtain authenticated return addresses that will validate
    correctly."*

Two distinct, separately-published reuse problems fall under this class:

1. **Same-context signing-oracle reuse** (Liljestrand et al., USENIX Security
   2019). A valid `(pointer, PAC)` pair signed under modifier *M* can be
   replayed anywhere the program later authenticates under the same *M*. With a
   16-bit PAC, the paper also notes collisions are reachable by the birthday
   bound — on the order of *"320 attempts on average"* to force a colliding
   signature across paths.
2. **Speculative PAC oracle — PACMAN** (Ravichandran et al., ISCA 2022). Even
   without reading a signed pointer, an attacker can *guess* a PAC and learn
   whether the guess was correct by observing whether a **speculative** `aut`+
   load left a microarchitectural trace, *without ever crashing*.

## Walkthrough

**Same-context reuse (PARTS, 2019).** Stock PA on Linux signs return addresses
keyed by SP, and signs all function pointers under a single shared modifier.
That means any leaked, validly-signed function pointer can be substituted for
another at a call site that uses the same modifier — the `autia`/`blraa`
sequence accepts it. PARTS narrows this by making the modifier carry a
**static type id**: pointers are *"signed with type IDs, which limits reuse of
signed return addresses within the same functions and signed function pointers
within the same types."* Reuse across types then fails verification. PARTS does
not eliminate reuse *within* a type/context — that residual is the
acknowledged limitation.

**Speculative oracle (PACMAN, 2022).** PACMAN *"takes an existing software bug
(memory read/write) and turns it into a more serious exploitation primitive (a
pointer authentication bypass)."* A PACMAN gadget has two speculative parts:

```text
# conceptual PACMAN gadget (from the paper's description)
if (cond):                       # mispredicted branch -> speculative window
    verified_ptr = aut(guess_ptr)   # 1. verify a *guessed* PAC speculatively
    load(verified_ptr)              # 2. transmit result via a side channel
```

Because verification happens speculatively, *"the PAC Oracle must never crash
if an incorrect guess is supplied"* — wrong guesses never reach architectural
state. The disclosed PoC distinguished correct vs. incorrect PACs with a
**Prime+Probe on the TLB**: a correct guess lets the speculative load proceed
and perturbs TLB state observably. Brute-forcing the small PAC field this way
recovers a valid PAC without any crash signal.

## Detection

- **Same-context reuse** is, by construction, *invisible* to PA itself — the
  `aut*` check passes. Detection therefore lives outside the primitive:
  shadow-stack / backward-edge CFI catches return-address substitution; type-
  or call-site-granular CFI catches forward-edge function-pointer swaps; an
  abnormal volume of `aut`-fault `BRK` exceptions (PA auth-failure traps) can
  flag *forgery* attempts but not successful reuse.
- **PACMAN** manifests as the precursors of any speculative side-channel
  attack: a tight loop of mispredicted branches over an `aut`+dependent-load,
  plus a TLB/cache Prime+Probe measurement loop. It requires a pre-existing
  memory-corruption bug to supply guess pointers, so the corruption itself is
  the more reliable detection surface.

## Mitigation

- **Diversify the modifier/context.** The PARTS contribution — type-tagged
  modifiers — shrinks the reuse set from "any pointer" to "pointers of the same
  static type at the same site." Call-site- or address-keyed modifiers reduce
  it further.
- **Combine PA with CFI / shadow stacks.** PA alone is an integrity check on a
  value; pairing it with a backward-edge shadow stack and forward-edge
  [kernel CFI](kernel-control-flow-integrity.md) removes the residual
  same-context reuse window.
- **Address the bug, not just the PAC.** PACMAN needs a memory R/W primitive;
  spatial/temporal safety (e.g. [MTE](arm-memory-tagging-extension.md)) denies
  it the corruption it stands on.
- **Speculation hardening.** Because PACMAN is a speculative side channel,
  generic Spectre-style mitigations (speculation barriers around `aut`, masking
  guarded loads) close the oracle. Later PA variants (FPAC / `arm-pacbti`
  fault-on-auth-fail) make a bad `aut` fault deterministically, which removes
  the silent mispredict path the oracle relied on. Mark this last point
  `unverified` where a specific silicon's FPAC behavior is not confirmed in a
  cited source.

## References

- [PAC it up: Towards Pointer Integrity using ARM Pointer Authentication (USENIX Security 2019)](https://www.usenix.org/conference/usenixsecurity19/presentation/liljestrand)
- [Protecting against run-time attacks with Pointer Authentication (Aalto SSG blog)](http://blog.ssg.aalto.fi/2019/06/protecting-against-run-time-attacks.html)
- [PACMAN: Attacking ARM Pointer Authentication with Speculative Execution (ISCA 2022)](https://pacmanattack.com/)
