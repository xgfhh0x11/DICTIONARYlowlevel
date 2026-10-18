# FineIBT

> Hardens coarse hardware CFI (Intel CET IBT `endbr64` landing pads) with a fine-grained software type-hash check at each indirect-call target.

## Mechanism

!!! note
    Intel CET IBT alone is coarse — any indirect branch may land on *any*
    `endbr64`, so all valid targets share one equivalence class. FineIBT narrows
    this by combining IBT with kCFI-style type checking: the compiler computes a
    per-prototype **hash**, the caller loads it into a scratch register
    (`%r10d` in Linux) immediately before the indirect call, and the callee's
    preamble (placed at `function-16`, the `__cfi_foo` symbol) subtracts the
    expected hash and traps (`ud2`) on mismatch. Because the check sits *after*
    the `endbr`, an attacker must satisfy hardware IBT *and* pass the software
    hash compare — pruning the target set from "all functions" to "functions of
    this exact type."

Built on kernel kCFI (`CONFIG_CFI_CLANG`) plus IBT (`CONFIG_X86_KERNEL_IBT`);
the kernel rewrites kCFI preambles into the FineIBT form at boot on IBT-capable
hardware. Overhead ~0-1.94% (SPEC CPU2017).

## Walkthrough

Build with `CONFIG_CFI_CLANG=y` and `CONFIG_X86_KERNEL_IBT=y` (Clang toolchain);
FineIBT is selected automatically at boot on IBT CPUs.

The target-side preamble (verbatim from the kernel patch):

```asm
__cfi_foo:
        endbr64
        subl    $hash, %r10d   ; caller put expected hash in r10d
        jz      1f             ; match -> fall through to foo
        ud2                    ; mismatch -> trap
        nop
1:
foo:
        endbr64
```

The caller loads the per-call-site type hash into `%r10d` before `call *reg`.

## Detection

A mismatch faults via `ud2`, surfacing as a kernel trap/oops rather than silent
corruption.

## Mitigation

!!! warning
    Clang still emits a second `endbr64` at `foo+0`, so an indirect call landing
    on `foo` directly — skipping the `__cfi_foo` preamble — satisfies IBT and
    elides the hash check. The fix ("x86/fineibt: Poison ENDBR at +0") poisons
    that second ENDBR via `cfi_rewrite_endbr()` once callers are redirected to
    the preamble.

Later work (FineIBT-BHI, 2025) adds a `CMOVNZ` to poison `%rdi` on the
speculative-mismatch path to blunt Branch History Injection. Compare
[Clang CFI](clang-cfi.md), [kernel CFI](kernel-control-flow-integrity.md), and
[Intel CET IBT](intel-cet-indirect-branch-tracking.md).

## References

- [x86/fineibt: Poison ENDBR at +0 (Linux kernel patch)](https://www.spinics.net/lists/kernel/msg4828502.html)
- [FineIBT: Fine-grain Control-flow Enforcement with Indirect Branch Tracking (arXiv 2303.16353)](https://arxiv.org/abs/2303.16353)
