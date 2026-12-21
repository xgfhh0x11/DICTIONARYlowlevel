# BlindSide (speculative probing)

> Probe a KASLR-randomized kernel without crashing it by dereferencing corrupted code pointers only on speculatively-executed paths, enabling BROP-style blind exploitation in the Spectre era.

## Mechanism

!!! note
    BlindSide performs **memory-corruption-based speculative control-flow hijacking**.
    Rather than hijacking control flow architecturally, the attacker corrupts a code
    pointer that is dereferenced only on a branch path that is **not architecturally
    taken** but **is speculatively executed**. All faults from the repeated probing are
    suppressed in the speculative domain, while the attacker leaks the
    success/failure signal through a microarchitectural (cache) side channel instead of a
    crash.

This **breaks the "crash-on-wrong-guess" assumption** of classic Blind ROP (BROP): a wrong
address guess would normally crash the target, letting the attacker distinguish good and
bad guesses. Under speculative probing the wrong-guess dereference is squashed when the
misprediction resolves, producing **no architectural fault** — so the attacker can probe
the randomized kernel repeatedly without ever crashing it. Retpoline does not help,
because the pointer is genuinely corrupted in real code and merely *executed*
speculatively.

## Walkthrough

The probing signal is a **FLUSH+RELOAD** cache timing channel: if speculative execution
touched a chosen memory location, a later access to it is measurably faster (cached).
Primitives are layered:

```text
stage 1  - locate base addresses of important regions (derandomize KASLR)
stage 2  - probe gadgets:  is this a valid code page? a data page? a specific gadget?
           (each probe = corrupt-pointer-on-speculative-path + FLUSH+RELOAD readout)
```

Demonstrated end-to-end results from the paper:

- Derandomizing KASLR to mount ROP.
- Defeating fine-grained schemes including execute-only memory / FGKASLR, shown by leaking
  a **root password hash**.
- Dumping kernel text to enable JIT-ROP.

!!! warning
    BlindSide assumes a memory-corruption primitive (e.g. a heap overflow) to plant the
    corrupted pointer; the speculative angle is what makes the subsequent probing
    crash-free, not the initial corruption itself.

## Mitigation

The paper argues existing Spectre mitigations and FGKASLR are insufficient, because the
corruption is architectural and only the dereference is speculative. The defensive
direction is to prevent speculative dereference of corrupted pointers (e.g. via
speculation barriers around vulnerable indirect branches / pointer loads).

## References

- [BlindSide — Speculative Probing (VUSec)](https://www.vusec.net/projects/blindside/)
- [Speculative Probing: Hacking Blind in the Spectre Era (writeup)](https://topicsec.github.io/posts/hacking-blind/)
