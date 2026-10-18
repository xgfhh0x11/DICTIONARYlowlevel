# Stack variable auto-init (INIT_STACK)

> Compiler-driven initialization of otherwise-uninitialized automatic (stack) variables to zero or a poison pattern, eliminating the uninitialized-stack-memory infoleak and exploitation class.

## Mechanism

!!! note
    Uninitialized automatic variables and struct **padding** retain whatever was last
    on the stack or in registers. If that memory is later copied to userspace it
    **leaks kernel data** (an infoleak); if it is consumed as control data it becomes
    an **uninitialized-use** exploitation primitive — "uninitialized stack memory
    contains old/attacker-controlled data."

    The compiler flag `-ftrivial-auto-var-init=<mode>` forces every otherwise-
    uninitialized automatic variable (including padding) to a defined value at
    function entry, eliminating the whole bug class. The modes:

    - `=uninitialized` — default / off.
    - `=zero` — initialize everything (including padding) to zero. **Safest** for
      security: zero is a benign default for strings, pointers, indices, and sizes.
    - `=pattern` — fill with a debug poison. Clang uses repeating `0xAA` ("infinite
      scream") for 64-bit integers (`0xFF` for float/double; `0xFF` repeating on
      32-bit); **GCC uses `0xFE` repeating**. Pattern is better for *finding* bugs
      because the values are designed to crash latent logic errors, but it has a
      higher chance of triggering existing bugs.

    The compiler optimizes away initialization it can prove redundant (e.g.
    `int x = 123;`). In GCC this is implemented via an internal `.DEFERRED_INIT`
    call inserted at gimplification.

    The Linux kernel exposes this through `security/Kconfig.hardening` under the
    menuconfig prompt *"Initialize kernel stack variables at function entry"*:

    - `CONFIG_INIT_STACK_NONE` — no auto-init (weakest).
    - `CONFIG_INIT_STACK_ALL_PATTERN` — `-ftrivial-auto-var-init=pattern`
      (requires `CC_HAS_AUTO_VAR_INIT_PATTERN`; incompatible with `KMSAN`).
    - `CONFIG_INIT_STACK_ALL_ZERO` — `-ftrivial-auto-var-init=zero`
      (requires `CC_HAS_AUTO_VAR_INIT_ZERO`; incompatible with `KMSAN`).
      **This is the default** when the compiler supports it; otherwise `INIT_STACK_NONE`.

    Toolchain history: originally Clang-only (~Clang 8). The `=zero` variant was
    gated behind the long flag
    `-enable-trivial-auto-var-init-zero-knowing-it-will-be-removed-from-clang`
    while its standardization was debated; the kernel invoked
    `-ftrivial-auto-var-init=zero -enable-trivial-auto-var-init-zero-knowing-it-will-be-removed-from-clang`.
    **GCC 12** added support (uninitialized/pattern/zero plus the opt-out attribute).
    **Clang 16** dropped the long-flag requirement; **Clang 18** removed the flag.

    This is distinct from [stackleak-stack-erase-on-syscall-return](stackleak-stack-erase-on-syscall-return.md),
    which erases the *used* stack region on syscall return; auto-init instead defines
    locals at *function entry*. They are complementary.

## Walkthrough

Kernel configuration (zero, the recommended setting):

```
menuconfig -> Kernel hardening options
          -> Initialize kernel stack variables at function entry
          -> (X) zero-init everything (strongest and safest)
```

Resulting `.config`:

```
# CONFIG_INIT_STACK_NONE is not set
# CONFIG_INIT_STACK_ALL_PATTERN is not set
CONFIG_INIT_STACK_ALL_ZERO=y
```

Compiler behavior on a small example — a local left unwritten then read:

```c
/* leak.c */
#include <stdio.h>
void dump(void) {
    char buf[16];                 /* never initialized */
    fwrite(buf, 1, sizeof buf, stdout);
}
```

```console
$ clang -ftrivial-auto-var-init=uninitialized -o leak_off leak.c   # stale stack bytes
$ clang -ftrivial-auto-var-init=zero          -o leak_zero leak.c  # buf is auto-zeroed
$ gcc-12 -ftrivial-auto-var-init=pattern      -o leak_pat  leak.c  # buf filled 0xFE...
```

With `=zero`, `buf` reads back as 16 NUL bytes regardless of prior stack contents —
the infoleak is gone. With `=pattern`, GCC fills `0xFE` (Clang `0xAA`), turning
accidental reliance on stale data into an obvious, debuggable value.

Opting a hot variable out (performance-critical paths):

```c
char scratch[4096] __attribute__((uninitialized));   /* excluded from auto-init */
```

Performance: pattern init is commonly cited at ~3–5% runtime overhead; zero is equal
or cheaper and produces more compact code. Clang's `-ftrivial-auto-var-init-stop-after=<N>`
and `-ftrivial-auto-var-init-max-size` exist for bisecting/limiting coverage.

## Detection

Not an attacker technique — this is a defense. To audit coverage, confirm the build
actually passed the flag (e.g. inspect `CC_HAS_AUTO_VAR_INIT_ZERO` and the emitted
`.DEFERRED_INIT` / zeroing in disassembly of a function with an unused local).

## Mitigation

Known gaps and caveats (i.e. where this defense is weaker or has friction):

- It is a semantic change to C and can **mask `-Wuninitialized` warnings**; GCC/Clang
  were adjusted to keep emitting those diagnostics, but static analyzers can no longer
  distinguish intentional reliance on auto-zeroing from genuine uninitialized-use bugs.
- Dynamically-sized objects (VLAs) need special `MEMSET`/`MEMCPY` handling and are not
  always covered identically.
- It does not address heap initialization; pair with [init-on-alloc](init-on-alloc.md)
  and [init-on-free](init-on-free.md) for slab/page allocations.
- GCC-plugin-based predecessors ([structleak-structure-auto-init](structleak-structure-auto-init.md))
  could confuse tools like KASAN.

## References

- [linux/security/Kconfig.hardening (torvalds/linux)](https://github.com/torvalds/linux/blob/master/security/Kconfig.hardening)
- [The Linux Kernel — Kernel Self-Protection](https://www.kernel.org/doc/html/latest/security/self-protection.html)
- [Preventing kernel-stack leaks (LWN.net)](https://lwn.net/Articles/748642/)
- [Comparing GCC and Clang security features (LWN.net)](https://lwn.net/Articles/798913/)
- [security: allow using Clang's zero initialization for stack variables (LWN.net)](https://lwn.net/Articles/823152/)
- [Security things in Linux v5.9 (Kees Cook)](https://outflux.net/blog/archives/2021/04/05/security-things-in-linux-v5-9/)
- [add -ftrivial-auto-var-init to gcc (gcc-patches)](https://gcc.gnu.org/pipermail/gcc-patches/2021-February/565514.html)
- [Deprecate -enable-trivial-auto-var-init-zero-knowing-it-will-be-removed-from-clang (D125142)](https://reviews.llvm.org/D125142)
- [Zero initialized memory (Android Open Source Project)](https://source.android.com/docs/security/test/memory-safety/zero-initialized-memory)
