# ASM.js / ASM.JS-targeted JIT Spray

> Abuse Firefox's asm.js JIT to emit attacker-chosen integer constants verbatim into executable pages; jumping into the middle of those constants executes hidden instruction bytes, bypassing ASLR and DEP (CVE-2017-5400).

## Mechanism

!!! note "Why it works"
    DEP makes data pages non-executable; ASLR hides where code lives. A JIT defeats
    both *for the attacker* because it **writes new executable code at runtime** —
    and it embeds **attacker-controlled constants** directly into that code.

    In Firefox's asm.js JIT, the statement `VAL = (VAL + 0xA8909090)|0;` compiles to
    `ADD EAX, 0xA8909090` — the constant `0xA8909090` is emitted literally into an
    executable JIT page. x86 has no instruction alignment, so **jumping one byte
    into that instruction** reinterprets the constant's bytes as new instructions:
    `0x90 0x90 0x90` decode as three `NOP`s and `0xA8` becomes `TEST AL, imm8`,
    consuming the following byte. By encoding gadget bytes inside many such
    constants and instantiating the asm.js module thousands of times (~0x1000
    regions), the attacker **sprays** copies of a NOP-sled-plus-payload across a
    large, predictable address range.

    On Windows x86, `VirtualAlloc()` hands out 64 KB-aligned pages (`0xXXXX0000`),
    so a fixed landing address such as `0x1c1c0053` reliably hits the sprayed
    region. The invariant both DEP and ASLR rely on — *the attacker cannot place
    known executable code at a known address* — is false, because the JIT does
    exactly that on demand. No info leak and no ROP chain are required.

## Walkthrough

**1. Emit constants that hide instructions.** Each asm.js add of a crafted
constant plants payload bytes:

```javascript
function spray(stdlib, ffi, heap) {
  "use asm";
  function g() {
    var x = 0;
    x = (x + 0xA8909090)|0;   // -> ADD EAX, 0xA8909090  (bytes: 05 90 90 90 A8)
    x = (x + 0xA8909090)|0;   // chain many -> sled of NOPs at off+1
    // ... continue with constants encoding the real shellcode ...
    return x|0;
  }
  return g;
}
```

**2. Spray many JIT regions.** Instantiate the module repeatedly so executable
copies blanket a predictable range:

```javascript
var mods = [];
for (var i = 0; i < 0x1000; i++)
    mods.push(spray(self, null, new ArrayBuffer(0x10000)).g);
```

**3. Redirect control into the sled.** With a memory-corruption primitive, set
EIP to a fixed mid-instruction offset inside the 64 KB-aligned spray:

```text
EIP = 0x1c1c0053   ; lands at off+1 of a sprayed ADD -> NOP sled -> payload
```

Expected result: execution slides through the embedded NOPs into the
constant-encoded shellcode — DEP and ASLR bypassed without a leak or ROP.

!!! warning "Mitigated by constant blinding"
    The fix class is **constant blinding** (XOR large immediates with a random
    cookie so the emitted bytes are unpredictable) plus randomized/guarded JIT
    page placement and W^X JIT (write then flip to execute). CVE-2017-5400 was
    fixed in Firefox 52 / ESR 45.8.

## Detection

A burst of JIT compilations producing many large-constant-laden executable pages,
and execution entering a JIT page at a non-entry offset, are anomalous — but the
technique is designed to look like ordinary asm.js numeric code.

## Mitigation

(*What stops it.*) Constant blinding (defeats embedding gadget bytes in
immediates), W^X / write-xor-execute JIT pages, randomized JIT region base, and
NX-by-default. See also [JIT spray](jit-spray.md) and
[constant-embedded gadget JIT spray](constant-embedded-gadget-jit-spray.md).

## References

- Mozilla. *Bug 1334933 (CVE-2017-5400): targeted ASM.JS JIT-Spray allows
  bypassing ASLR and DEP.* —
  <https://bugzilla.mozilla.org/show_bug.cgi?id=1334933>
- rh0dev. *The Return of the JIT.* —
  <https://rh0dev.github.io/blog/2017/the-return-of-the-jit/>
