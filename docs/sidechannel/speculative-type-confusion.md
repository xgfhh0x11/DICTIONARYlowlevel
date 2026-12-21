# Speculative type confusion

> A Spectre v1 vector in which a branch misprediction makes the victim execute with a variable holding a value of the **wrong type** — e.g. an attacker-chosen integer used as a pointer — transiently dereferencing it to leak memory.

## Mechanism

!!! note
    Spectre v1 is usually identified with **array bounds-check bypass**, but as
    Kirzner & Morrison observe, it can exploit *any* conditional-branch
    misprediction that makes the victim "execute code incorrectly." In
    **speculative type confusion (STC)** the mispredicted branch is one that
    normally guarantees a variable's **type or provenance**. While the branch is
    mispredicted, the victim runs a path that treats that variable as a
    *different* type than it actually holds — most dangerously, treating an
    attacker-controlled scalar as a **pointer** and dereferencing it. The
    invariant: a type/tag check (a `switch` on a union tag, a class/v-table
    dispatch in polymorphic code, a loop-termination check in a typed list
    iterator) is a *conditional branch*, and like any branch it can be
    mistrained or simply mispredicted on first execution. The transient path
    then forms a classic confused-deputy gadget — it reads from an
    attacker-determined address and leaks the value through a covert channel —
    but it does **not** look like the textbook `array[x]` bounds-check pattern,
    so pattern-matching defenses miss it.

## Walkthrough

Kirzner & Morrison show STC arising two ways: **attacker-introduced** (via
eBPF) and **compiler-introduced**.

1. **Find a type-guarding branch.** Locate code where a branch decides which
   type a variable is, e.g. a tagged union or a polymorphic dispatch. The
   "safe" architectural path uses the correct type; the *other* path would use
   the wrong one.

```c
// Architecturally, when tag==INT the value is a scalar, not a pointer.
// Under misprediction the CPU may transiently take the PTR arm,
// dereferencing an attacker-chosen integer as a pointer.
if (obj->tag == TAG_PTR)
    secret = *(obj->as_ptr);     // transiently reached even when tag==TAG_INT,
                                 // so obj->as_int is dereferenced as an address
else
    secret = obj->as_int;        // architecturally-correct path
```

2. **Mistrain the type check** so the CPU speculates into the wrong-type arm,
   then supply an object whose scalar field is the address to leak.

3. **Transient dereference + leak.** The wrong-type pointer load fetches secret
   memory; a dependent access encodes it into the cache for
   [flush-reload](flush-reload.md).

4. **eBPF case.** An unprivileged user loads an eBPF program; the verifier
   reasons about *architectural* safety but **not speculative control flow**,
   and eBPF's emitted Spectre mitigations target only bounds-check-bypass
   gadgets — so an STC gadget passes verification and yields a universal read
   primitive in kernel context.

??? example "Expected behavior"
    ```
    Class:         Spectre v1 (conditional branch misprediction)
    Confusion:     variable used as the WRONG type under misspeculation
                   (scalar dereferenced as pointer)
    Sources:       attacker-introduced (eBPF), compiler-introduced (C codegen)
    Reported:      eBPF universal read ~6.7 KB/s at 99% accuracy (Linux)
    Why it evades: not the array[x] pattern; verifier/mitigations miss it
    Discovery:     Kasper (VUSec) scans the kernel for such generalized gadgets
    ```

!!! warning
    A compiler can *introduce* STC where the source code had none, so manually
    auditing for "bad" patterns is unsound. The authors conclude that
    mitigations relying on statically/manually identifying bad code patterns
    "need to be rethought."

## Detection

VUSec's **Kasper** scanner finds generalized transient-execution gadgets in the
Linux kernel using taint analysis that models control (mispredicted branch),
data (secret access via arbitrary vulnerabilities), and leakage (cache, MDS,
port contention) — surfacing STC gadgets that pattern matchers miss.

## Mitigation

Comprehensive serialization rather than spot fixes: speculative load hardening
or `lfence` on the type-guarding branch, full compiler Spectre-mitigation modes
(not just bounds-check hardening), and extending the eBPF verifier/JIT to reason
about speculative paths. Broad controls such as
[indirect-branch-restricted-speculation](../mitigation/indirect-branch-restricted-speculation.md)
do not address PHT-driven v1 confusion.

## References

- [An Analysis of Speculative Type Confusion Vulnerabilities in the Wild (Kirzner & Morrison, USENIX Security 2021)](https://arxiv.org/pdf/2106.15601)
- [Kasper: Scanning for Generalized Transient Execution Gadgets in the Linux Kernel (VUSec, NDSS 2022)](https://www.vusec.net/projects/kasper/)
