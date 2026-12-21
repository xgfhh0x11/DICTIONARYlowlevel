# Heap/Stack Spray to Reduce ASLR Entropy

> Filling huge regions of address space with NOP sleds and shellcode so that a blindly guessed address is likely to land inside attacker-controlled memory, neutralizing the limited entropy ASLR provides.

## Mechanism

ASLR's protection scales with the number of randomized bits an attacker must guess. Spraying attacks attack the *probability* side of that equation: instead of guessing one exact address, the attacker makes a large fraction of the address space valid, so a single guess (or a corrupted-pointer dereference) very likely hits a useful target.

!!! note "Invariant the bypass breaks"
    ASLR assumes the attacker cannot predict where useful bytes live. A spray makes that prediction unnecessary by ensuring that *most* plausible addresses contain attacker bytes. Because large heap allocations are predictable and consecutive allocations are roughly sequential, the sprayed region ends up at roughly the same location every time, and the sprayed bytes double as both a valid address and a NOP-like instruction (e.g. `0x0c0c0c0c` on x86, forming a very large NOP sled). The remaining entropy is effectively reduced to whatever fraction of the space the spray fails to cover.

Shacham et al. (CCS 2004) quantified the underlying weakness for the brute-force cousin of this idea: PaX ASLR on 32-bit Linux provides only ~16 bits of entropy, and increasing re-randomization frequency "adds at most 1 bit of security." On 32-bit Windows heaps the entropy is even smaller (~8 bits / ~256 positions), so an attacker spraying enough memory statistically covers every possible position.

## Walkthrough

This is a **bypass** technique. The spray does not exploit a bug itself; it raises the success probability of an existing control-flow hijack.

1. **Allocate aggressively.** From script (classic browser case) or via a memory-pressure primitive, allocate many large heap blocks.
2. **Fill with sled + payload.** Each block is `NOP sled || shellcode`, repeated. A long sled before the payload widens the acceptable landing zone.
3. **Cover the guess space.** Inject enough blocks that any plausible jump target is inside sprayed memory. On a low-entropy 32-bit heap, spraying on the order of hundreds of MB can cover effectively all heap positions.
4. **Trigger the hijack.** Redirect execution (corrupted vtable/function pointer) to a fixed, hard-coded guess address.
5. **Land in the sled.** Even if the guess is off, it lands mid-sled and slides into the shellcode.

??? example "Browser heap spray (conceptual)"
    ```js
    var sled = unescape("%u0c0c%u0c0c");        // 0x0c0c0c0c sled
    while (sled.length < 0x10000) sled += sled;  // grow each block
    var spray = new Array();
    for (var i = 0; i < 4000; i++)               // many blocks
        spray[i] = sled + shellcode;
    // attacker then jumps to a fixed guess, e.g. 0x0c0c0c0c
    ```

!!! warning
    Spraying is probabilistic and works best against low-entropy targets. 64-bit ASLR offers far more entropy, so spraying alone is usually combined with, or supplanted by, an [info leak](info-leak-pointer-leak-aslr-bypass.md) on modern targets. The technique also assumes the sprayed pages are executable, so it is weakened by [NX/DEP](no-execute-data-execution-prevention.md) (driving the shift toward ROP-based payloads).

Expected result: with the heap saturated, a fixed-address jump reliably lands in attacker bytes, so ASLR no longer forces the attacker to recover the true randomized base.

## Mitigation

- Raise entropy: 64-bit [ASLR](address-space-layout-randomization.md) / [KASLR](kernel-address-space-layout-randomization.md) make full coverage by spraying impractical.
- Deny executable sprays: [`no-execute-data-execution-prevention`](no-execute-data-execution-prevention.md) (W^X) stops execution from sprayed data pages.
- Zero stale/uninitialized memory so sprayed remnants are less reliable: [`init-on-alloc`](init-on-alloc.md), [`init-on-free`](init-on-free.md).
- Build randomized binaries: [`position-independent-executable`](position-independent-executable.md).

## References

- [On the Effectiveness of Address-Space Randomization, Shacham et al., CCS 2004](https://hovav.net/ucsd/papers/sppgmb04.html)
- [Heap spraying (Wikipedia)](https://en.wikipedia.org/wiki/Heap_spraying)
