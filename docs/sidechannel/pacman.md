# PACMAN (speculative PAC oracle)

> Turn ARM Pointer Authentication into a brute-forceable oracle: speculatively verify guessed PAC values so that **wrong guesses never crash**, and read the verification result through a microarchitectural side channel (TLB Prime+Probe) — defeating PAC's role as the last line against control-flow hijacking on Apple M1.

## Mechanism

!!! note "Why it works"
    ARM Pointer Authentication (PAC) stores a cryptographic signature (the PAC) in
    the unused high bits of a pointer. The `aut*` instruction recomputes the PAC
    and faults if it mismatches, so a forged pointer normally **crashes** the
    program — which is exactly what makes the 16-bit PAC hard to brute force: each
    wrong guess is loud and fatal.

    PACMAN removes the crashes by doing the verification **speculatively**:

    - **PACMAN gadget:** a code pattern of the form
      `if (cond) { verified = aut(guess_ptr); load(verified); }`. The attacker
      controls `cond` (triggering the gadget) and `guess_ptr` (via an existing
      memory read/write bug).
    - **No crash:** the `aut` and dependent `load` happen on a **mispredicted /
      speculative** path. If the guessed PAC is wrong, the fault is squashed and
      never becomes architectural — so the program does **not** crash, and the
      attacker can try every value.
    - **Oracle / decode:** correct vs. incorrect PAC guesses leave **different
      microarchitectural footprints**. PACMAN reads them with **Prime+Probe on the
      TLB**: prime a TLB set with an eviction set, trigger the gadget, then probe —
      a correct PAC lets the speculative `load` execute and evict an entry, which
      is observable as a timing change.

    Because the M1 PAC is **16 bits**, exhaustively trying all values is cheap
    once crashes are suppressed — the paper estimates roughly **2.94 minutes on
    average** to find a valid PAC. PACMAN "removes the primary barrier to
    conducting control-flow hijacking attacks on a platform protected using
    pointer authentication," and the underlying microarchitectural behavior cannot
    be patched in software.

## Walkthrough

PACMAN combines a memory-corruption bug (to place the guessed pointer) with a
speculative PAC oracle.

```c
// Conceptual PACMAN oracle. cond is mistrained to be speculatively-taken;
// the architectural path keeps cond false so no real fault commits.
// guess_ptr carries the attacker's candidate PAC in the high bits.
if (cond) {                       // speculated TRUE, architecturally FALSE
    void *verified = aut(guess_ptr, ctx);   // speculative PAC check
    (void)*verified;              // speculative load -> touches TLB iff PAC ok
}
```

The Prime+Probe oracle around the gadget:

```text
1. PRIME    fill a target TLB set with a known eviction set
2. TRIGGER  invoke the PACMAN gadget with a candidate PAC guess
3. PROBE    time the eviction set:
              - an entry was evicted  -> speculative load ran -> PAC GUESS CORRECT
              - no eviction           -> PAC guess incorrect
4. repeat over all 2^16 candidate PACs -> recover the valid PAC, no crashes
```

Brute-force cost on Apple M1:

```text
PAC size            16 bits  (2^16 candidate values)
crash on wrong guess  none (suppressed via speculative execution)
avg time to forge   ~2.94 minutes
```

!!! warning
    PACMAN is **not** a standalone remote exploit. It presupposes an existing
    memory-corruption vulnerability and a usable PACMAN gadget in the victim; it
    supplies the missing piece — forging a valid PAC without crashing — that lets
    that bug bypass pointer authentication. PoCs were demonstrated across
    privilege levels on the Apple M1.

## Mitigation

- **Fix the underlying memory-safety bug:** PACMAN needs a memory read/write
  primitive to work; eliminating it removes the attack.
- **Avoid PACMAN gadgets:** don't speculatively authenticate-then-dereference a
  pointer whose value an attacker can influence; add speculation barriers on
  PAC-verified pointers.
- Hardware/firmware speculation controls that prevent leaking the PAC-check
  outcome through microarchitectural state.

## References

- [PACMAN: Attacking ARM Pointer Authentication with Speculative Execution — official site](https://pacmanattack.com/)
- [PACMAN paper PDF (MIT CSAIL)](https://cap.csail.mit.edu/sites/default/files/research-pdfs/PACMAN-%20Attacking%20ARM%20Pointer%20Authentication%20with%20Speculative%20Execution.pdf)
- [PACMAN — ISCA 2022 (ACM DL)](https://dl.acm.org/doi/10.1145/3470496.3527429)
