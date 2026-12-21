# LeJIT (JIT spray extended to ARM)

> "Too LeJIT to Quit": a gadget-chaining JIT-spray technique that ports JIT spraying from x86 to ARM's fixed-width ISA and defeats the constant-blinding defenses that stopped the x86 attack.

## Mechanism

!!! note "Why it works"
    Classic [JIT spray](jit-spray.md) abuses x86's *variable-length, unaligned*
    instruction stream: attacker-chosen constants emitted by the JIT (e.g.
    `0x3c909090` immediates) can be re-decoded from a mid-instruction offset into
    an unintended, executable payload. ARM was assumed immune because it is a
    **fixed-width** RISC ISA — you cannot jump into the middle of a 4-byte
    instruction and get a different one.

    LeJIT breaks that assumption with **gadget chaining**: instead of one
    reinterpreted stream, "high level code invokes short sequences of unintended
    and intended instructions called gadgets just like a function call," chaining
    many small JIT-emitted gadgets into a payload. The key primitive exploits the
    overlap between the 32-bit ARM/Thumb-2 and 16-bit Thumb encodings: by forcing
    the JIT to emit a 32-bit bitwise **AND** instruction (over which the attacker
    controls ~20 bits), the same bytes re-decode as *two* 16-bit Thumb-2
    instructions — the first doing useful work for the attacker, the second acting
    as an unconditional PC-relative forward branch into the next gadget.

    Invariant the attacker restores: even on a fixed-width ISA, *attacker-influenced
    immediate fields plus alternate (Thumb) decoding* yield a controllable, self
    -branching instruction stream — so W^X / DEP on a *writable-and-executable* JIT
    region is not enough.

## Walkthrough

This is an offensive technique catalogued here because it lives in the
defense/bypass space of JIT mitigations. The published proof of concept targets
**WebKit's JavaScriptCore** on ARM.

**1. Force constant emission from script.** JS arithmetic / bitwise ops cause the
baseline JIT to emit instructions carrying attacker-controlled immediates:

```text
// JS that drives JavaScriptCore to emit 32-bit AND with a chosen immediate
var x = obj & 0x0001abcd;   // immediate bits become payload bytes
```

**2. Reinterpret one 32-bit AND as two Thumb-2 halfwords.** The emitted 4-byte
ANDS, entered one halfword in, decodes as:

```text
[ 32-bit ARM/Thumb-2 ANDS  ]   <- intended encoding
 ^hw0          ^hw1
 |             |
 |             +--> hw1: unconditional PC-relative forward branch (-> next gadget)
 +----------------> hw0: attacker-useful 16-bit Thumb instruction
```

Repeating this yields a *self-sustaining gadget chain*: each gadget does work then
branches forward to the next, threading through the sprayed JIT buffer.

!!! warning "Why x86-era mitigations fail here"
    JavaScriptCore shipped **constant blinding**, which XORs large immediates with a
    random cookie so they can't be chosen by the attacker. LeJIT's gadgets are
    generated so they "do not rely on constants" (or rely only on 1-byte constants),
    so blinding the wide immediates leaves the chain intact — "existing JIT spray
    mitigations that were sufficient against the x86 version ... fall short."

## Detection

Defensive signals: anomalous JIT-region content (long runs of repeated
emit-immediate patterns / high gadget density), unexpected control transfers
*within* a JIT page, and W^X violations if the JIT region is ever made
non-writable-while-executable.

## Mitigation

(*Bypass context / residual defenses.*) Because constant blinding is insufficient,
robust defenses move to the JIT *structure*: per-page W^X with a separate writable
alias (dual mapping) plus constant blinding of even small immediates, code
randomization / NOP insertion to break gadget alignment, and removing the
writable+executable window entirely (e.g. out-of-process or hardened JITs). See
[constant-embedded-gadget-jit-spray](constant-embedded-gadget-jit-spray.md) and
[asm.js-targeted JIT spray](asm-js-asm-js-targeted-jit-spray.md) for related
variants, and [DEP/NX](no-execute-data-execution-prevention.md) for the baseline
W^X assumption LeJIT works around.

## References

- Lian, Chen, Shacham, Hand. *Too LeJIT to Quit: Extending JIT Spraying to ARM.*
  NDSS 2015. —
  <https://www.ndss-symposium.org/ndss2015/ndss-2015-programme/too-lejit-quit-extending-jit-spraying-arm/>
- Lian, Chen, Shacham, Hand. *Too LeJIT to Quit (full paper, PDF).* —
  <https://hovav.net/ucsd/dist/lejit.pdf>
