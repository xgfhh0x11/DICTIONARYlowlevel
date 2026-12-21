# Constant-Embedded Gadget JIT Spray (non-blinded constants)

> Smuggle attacker bytes into an executable JIT page as large immediate constants, then enter mid-instruction (unaligned) so they re-decode into a NOP-sled-plus-gadget — defeating partial constant blinding.

## Mechanism

!!! note
    A JIT emits any literal constant from attacker script directly into the
    executable page as an instruction immediate. Because x86 instructions are
    variable-length and unaligned, the attacker sprays thousands of copies of an
    XOR-chain of large constants, then transfers control one byte *off* the
    intended boundary. At that unaligned offset the constant bytes re-decode as
    an entirely different, attacker-chosen instruction stream — leading bytes act
    as a NOP sled (so an imprecise jump still lands) and later bytes form the
    gadget/shellcode. This bypasses W^X (the JIT page is executable) and ASLR
    (the spray's high hit probability).

The standard defense is **constant blinding**: XOR each emitted immediate with a
random cookie (`emit(K ^ cookie); xor reg, cookie`). This atom abuses JITs that
do *not* blind, or blind only some constants.

## Walkthrough

The aligned JIT output for an XOR-chain (the four immediate bytes are
attacker-controlled):

```text
0:  b8 44 33 22 11      mov  $0x11223344,%eax
5:  35 11 22 33 44      xor  $0x44332211,%eax
a:  35 11 22 33 44      xor  $0x44332211,%eax
```

Jumping to offset `1` (into the immediate) re-decodes the *same bytes* as:

```text
1:  44                  inc  %esp
2:  33 22               xor  (%edx),%esp
4:  11 35 11 22 33 44   adc  %esi,0x44332211
a:  35 11 22 33 44      xor  $0x44332211,%eax
```

Blazakis's classic ActionScript demo chained the constant `0x3c909090`: at the
off-by-one offset the `90 90 90` bytes decode as `nop; nop; nop` (a sled) and
`3c` begins the next opcode, so each 4-byte immediate yields three NOPs plus one
gadget byte, repeated to build a reliable sled+payload.

??? example "Dachshund: defeating partial blinding (NDSS 2015)"
    Athanasakis et al. showed real engines blind only ≥3-byte immediates,
    leaving 1-/2-byte constants and floating-point/`double` mantissas in typed
    arrays unblinded. Packing the gadget into those surviving constants still
    allows dynamic ROP-gadget injection (demonstrated in Firefox and 64-bit IE).
    Extending blinding to small constants costs up to ~80%, so engines didn't.

## Detection

Monitor for many near-identical JIT allocations (spray signature),
constant-heavy hot functions, and control transfers landing at non-instruction
boundaries inside JIT pages.

## Mitigation

Blind *all* immediates (incl. small + FP), enforce W^X for JIT pages (dual
RW/RX mapping, never RWX), constant pooling (move literals to a non-executable
data pool), random NOP insertion, and CFI on JIT-page entry to forbid unaligned
entry. See [JIT spray](jit-spray.md) and [LeJIT](lejit.md).

## References

- [JIT spraying — Wikipedia (byte-level disassembly)](https://en.wikipedia.org/wiki/JIT_spraying)
- [The Devil is in the Constants: Bypassing Defenses in Browser JIT Engines (NDSS 2015)](https://www.ndss-symposium.org/ndss2015/ndss-2015-programme/devil-constants-bypassing-defenses-browser-jit-engines/)
