# JIT Spray (DEP+ASLR bypass)

> Abuse a just-in-time compiler to emit attacker-chosen constants verbatim into executable pages, then jump mid-instruction so those constant bytes decode as a NOP sled plus shellcode — defeating DEP/W^X and ASLR without a leak or ROP chain (Blazakis, 2010).

## Mechanism

!!! note "Why it works"
    DEP/W^X makes data pages non-executable and ASLR hides where code lives. A JIT
    breaks both invariants *for the attacker*: it **writes new executable code at
    runtime** and it embeds **attacker-controlled constants** directly into that
    code.

    - A scripting expression full of large constants — `var x = 0x3c909090 ^
      0x3c909090 ^ ...;` — compiles to a chain of x86 instructions like
      `XOR EAX, 0x3c909090`, each one emitting the literal bytes `90 90 90 3c` into
      an executable JIT page.
    - x86 has **no instruction alignment**, so *jumping one byte into* such an
      instruction reinterprets the constant: the `0x90` bytes decode as `NOP`s and
      the following opcode byte begins a new instruction. By packing gadget/shellcode
      bytes inside many constants and instantiating the JIT'd function many times,
      the attacker **sprays** copies of a NOP-sled-plus-payload across a large,
      predictable address range.
    - Because the sprayed range is large and JIT pages cluster at coarse alignments,
      a *fixed* landing address reliably lands inside the spray — so no info leak
      (ASLR) and no `RET` chain (DEP/ROP) is needed; control just slides through the
      sled into the constant-encoded payload.
    - The technique was introduced in Dion Blazakis's 2010 *Interpreter Exploitation:
      Pointer Inference and JIT Spraying*, demonstrated against the ActionScript JIT
      in Adobe Flash. It requires a variable-length ISA: fixed-length, aligned ISAs
      like ARM cannot be jumped into mid-instruction the same way.

    Invariant both DEP and ASLR rely on — *the attacker cannot place known executable
    code at a known address* — is false, because the JIT does exactly that on demand.

## Walkthrough

**1. Encode payload bytes inside JIT'd constants.** Each XOR of a crafted immediate
plants four payload bytes into the executable page:

```text
; source:  x = (0x3c909090 ^ 0x3c909090 ^ 0x3c909090 ^ ...);
; emitted: B8 90 90 90 3C    MOV EAX, 0x3c909090
;          35 90 90 90 3C    XOR EAX, 0x3c909090
;          35 90 90 90 3C    XOR EAX, 0x3c909090
```

**2. Reinterpret by entering at off+1.** Skipping the leading opcode byte turns the
stream into a sled that consumes each instruction's own opcode:

```text
; entry at offset +1:
90               NOP
90               NOP
90               NOP
3C 35            CMP AL, 0x35     ; harmless, advances to next constant -> sled
```

**3. Spray many copies.** Instantiate the JIT'd function thousands of times so
executable copies blanket a predictable range, then redirect control with a
corruption primitive to a fixed mid-instruction address:

```text
EIP = 0x0c0c0c0d   ; lands at off+1 inside a sprayed region -> NOP sled -> payload
```

Expected result: execution slides through the embedded NOPs into the
constant-encoded shellcode. DEP and ASLR bypassed with no leak and no ROP.

!!! warning "Defeated by constant blinding + W^X JIT"
    The standard fix is **constant blinding**: XOR large immediates with a per-process
    random cookie before emission so the bytes the attacker sees are unpredictable;
    combined with randomized/guarded JIT page placement, random NOP-insertion to
    break alignment, and **W^X JIT** (pages are writable *or* executable, never both —
    write the code, then flip to execute). See related variants
    [asm.js-targeted JIT spray](asm-js-asm-js-targeted-jit-spray.md) and
    [constant-embedded gadget JIT spray](constant-embedded-gadget-jit-spray.md).

## Detection

A burst of JIT compilations producing many large-constant-laden executable pages,
or execution entering a JIT page at a non-entry (mid-instruction) offset, is
anomalous — though by design the input looks like ordinary numeric script.

## Mitigation

(*What stops it.*) Constant blinding (defeats byte-smuggling in immediates), W^X /
write-xor-execute JIT pages, randomized JIT region base and guard pages, and
NX-by-default. These attack the spray's two assumptions — predictable bytes and a
predictable address.

## References

- Dion Blazakis. *Interpreter Exploitation: Pointer Inference and JIT Spraying*
  (Black Hat / Defcon 2010). —
  <https://github.com/emintham/Papers/blob/master/Blazakis-%20Interpreter%20Exploitation:%20Pointer%20Inference%20and%20JIT%20Spraying.pdf>
- Wikipedia. *JIT spraying.* — <https://en.wikipedia.org/wiki/JIT_spraying>
