# Clang CFI (forward-edge, LTO)

> LLVM's `-fsanitize=cfi`: a compile-time forward-edge CFI that validates indirect calls and C++ casts against their expected static type using LTO bit-set / jump-table checks.

## Mechanism

!!! note
    Clang CFI is a **forward-edge** defense. It instruments indirect calls,
    virtual/non-virtual calls, and pointer casts so that at runtime the target's
    actual dynamic type is checked against the set of types allowed at that
    site. The allowed-target sets are compiled to compact **bit-sets** and
    **jump-table** range checks — which is why the scheme is link-time-optimization
    dependent: the whole-program view from `-flto` is needed to enumerate every
    legal vtable or function of a given type. It is decomposed into independent
    schemes: `cfi-vcall`, `cfi-nvcall`, `cfi-derived-cast`, `cfi-unrelated-cast`,
    `cfi-icall`, `cfi-mfcall`, plus the umbrella `cfi`.

By default a violation **traps** immediately (an illegal-instruction / `ud2`
abort with no message); diagnostics and recovery are opt-in.

## Walkthrough

Compile + link with LTO and hidden visibility:

```sh
clang -flto -fvisibility=hidden -fsanitize=cfi -o app app.c
```

`-fvisibility=hidden` is needed so classes without explicit visibility are still
checked rather than conservatively excluded. An LTO-capable linker (lld/gold) is
required. Enable a single sub-scheme with e.g. `-fsanitize=cfi-icall`.

Default on violation: a silent **trap** (`ud2` on x86). To get a diagnostic
instead, add `-fno-sanitize-trap=cfi`:

??? example "Runtime CFI diagnostic"
    ```text
    bad-cast.cpp:109:7: runtime error: control flow integrity check for type 'B'
    failed during base-to-derived cast (vtable address 0x000000425a50)
    ```

Cross-shared-object enforcement: add `-fsanitize-cfi-cross-dso`, which emits
type checks across DSO boundaries instead of confining them to one LTO unit.

## Mitigation

CFI's type equivalence classes are **coarse** — any function/vtable of the
matching type is a legal target, so an attacker can redirect control to a
different-but-type-compatible target. Academic bypasses show even precise CFI is
insufficient without return-address integrity: see
Control Jujutsu (imprecision of real pointer analysis) and
Control-Flow Bending (valid-but-infeasible CFG
traces). Kernel-side, this is hardened with [FineIBT](fineibt.md) and
[kernel CFI](kernel-control-flow-integrity.md).

## References

- [Control Flow Integrity — Clang documentation](https://clang.llvm.org/docs/ControlFlowIntegrity.html)
- [Control-Flow Bending (Carlini et al., USENIX Security 2015)](https://www.usenix.org/conference/usenixsecurity15/technical-sessions/presentation/carlini)
