# Windows eXtended Flow Guard

> A type-aware hardening of Control Flow Guard: each indirect call must reach a function whose prototype hash matches the hash the compiler recorded at the call site, shrinking the "any valid entry point" target set to "entry points of the right type."

## Mechanism

!!! note "Why it works"
    Coarse [Control Flow Guard](windows-control-flow-guard.md) accepts *any* address
    in the function table as a legal indirect-call target, so an attacker can still
    redirect a call to a different — but bitmap-valid — function. eXtended Flow
    Guard (XFG) tightens this by binding each indirect call to the **type signature**
    of its intended callee.

    - "XFG, at compile time, produces a 'type-based hash' of a function that is
      going to be called in a control flow transfer." The hash is derived from the
      function's structural prototype — return type, parameter count, per-parameter
      type hashes, variadic flag and calling convention; per Quarkslab's analysis it
      is the first 8 bytes of a SHA-256 of those inputs, with fixed bit masks applied
      (and the low bit reserved), yielding the widely quoted ~55-bit effective hash.
      **Function names are not part of the hash** — only the type shape is.
    - The hash is stored **immediately before the function**, "8 bytes above the
      target function," in read-only memory. Microsoft treats it as "immutable" —
      it "cannot be modified by an attacker, due to its read only state."
    - At the call site the expected hash is materialized into a register (`r10`) and
      the XFG dispatch routine "compares the hash 8 bytes above RAX (our target
      function) with the hash preserved in R10." On mismatch the process is
      terminated; on match control transfers.
    - XFG is enabled with the `/guard:xfg` toolchain flag (command-line only;
      requires recent VS 2019+ and Windows 10 21H1+). "When XFG is enabled, CFG is
      still enabled" — XFG layers the type check on top of the existing bitmap
      validation.

    Invariant: *an indirect call may only reach a function whose prototype hash
    equals the hash fixed at the call site*, so type-incompatible targets — the bulk
    of the CFG-legal set — are no longer reachable.

## Walkthrough

**1. Build with XFG.** XFG is not exposed in the Visual Studio GUI; pass the flag
on the command line to compiler and linker:

```text
cl /guard:xfg test.cpp /link /guard:xfg
```

**2. The recorded hash sits before each protected function.** Disassembly shows an
8-byte value immediately preceding the function entry, loaded as the expected hash
at the call site:

```text
; expected callee hash placed 8 bytes before the function body
   <hash:8 bytes>
target_func:
   ...
```

**3. The dispatch check.** Before the indirect call, the compiler loads the
expected hash into `r10`, then the XFG dispatch routine compares it against the
8 bytes preceding the actual target:

```text
mov     r10, <expected_prototype_hash>   ; expected callee type hash
; XFG dispatch: cmp r10, [rax-8]  -> mismatch => terminate
call    <xfg_dispatch>                   ; rax = target function
```

??? example "Hash construction (Quarkslab)"
    The MSVC back end takes the truncated SHA-256 of the prototype description and
    applies fixed masks — `hash &= 0xFFFDBFFF7EDFFB70; hash |= 0x8000060010500070`
    — which is why XFG hashes look non-random and why the effective entropy is
    below a full 64 bits.

!!! warning "XFG is a superset of CFG, not a replacement"
    XFG keeps CFG's bitmap check active. Both depend on whole-program coverage;
    indirect calls in non-XFG modules fall back to coarse CFG (or no check at all).

## Detection

The presence of pre-function hash bytes plus `/guard:xfg` load-config flags in
`dumpbin`/PE tooling distinguishes XFG binaries; an XFG violation, like CFG,
fast-fails the process.

## Mitigation

(*Residual risk / how it's bypassed.*) XFG only tightens the **forward edge**; it
provides **no** backward-edge protection, so return-address ROP is unaffected and
must be covered by [hardware-enforced stack protection](windows-hardware-enforced-stack-protection.md).
On the forward edge the hash is not a cryptographic per-instance secret: it is a
fixed, ~55-bit, type-derived value, so distinct functions sharing a prototype share
a hash and remain interchangeable. The documented theoretical attack is to locate
an opcode sequence whose preceding bytes already match the required hash (or a
gadget reachable via an existing valid pair), then use a read/write primitive to
point the call there — difficult but not excluded. Because XFG is built on CFG,
every CFG coverage gap (non-instrumented modules, JIT regions) is inherited.

## References

- Connor McGarr. *Exploit Development: Between a Rock and a (Xtended Flow) Guard
  Place: Examining XFG.* — <https://connormcgarr.github.io/examining-xfg/>
- Quarkslab. *How the MSVC Compiler Generates XFG Function Prototype Hashes.* —
  <https://blog.quarkslab.com/how-the-msvc-compiler-generates-xfg-function-prototype-hashes.html>
- OffSec. *eXtended Flow Guard Under The Microscope.* —
  <https://www.offsec.com/blog/extended-flow-guard/>
