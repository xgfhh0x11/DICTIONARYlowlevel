# ret2csu without __libc_csu_init

> On glibc 2.34+ the classic `__libc_csu_init` "universal gadget" is gone, so ret2csu-style argument loading must be sourced from other CRT/libc routines (e.g. setcontext-like or wide register-restore gadgets) instead.

## Mechanism

!!! note "The invariant"
    [ret2csu](ret2csu.md) relied on a compiler-emitted epilogue inside `__libc_csu_init` that reliably appeared in every non-PIE glibc binary and gave attackers control of `rdx` (the scarce third System V argument register). Starting with **glibc 2.34**, the C startup code was hardened: `__libc_csu_init` is no longer emitted, and startup was reorganized around `__libc_start_main` / `__libc_start_call_main`. Binaries built against glibc 2.34+ (e.g. Ubuntu 22.04's 2.35) therefore lack the universal `pop rdi/rsi` + `mov rdx,...; call` gadget pair.

    The invariant that broke is *availability*: the technique was never a memory-safety boundary, it was a convenience guaranteed by the toolchain. Removing the guaranteed gadget does not stop argument loading — it only forces the attacker to **find an equivalent register-loading primitive elsewhere** in the target binary or in mapped libraries. The defensive value is that small/static binaries lose their easy `rdx` control, raising the bar for `mprotect`/`write`-style 3-argument calls.

## Walkthrough

High-level options once the classic CSU gadget is absent:

1. **Source gadgets from libc itself.** With a libc base leak, search the loaded libc for `pop rdx; ret`, `pop rdx; pop r12; ret`, or `mov rdx, ...; ret` style sequences. They exist somewhere in libc even when the CRT epilogue is gone.

2. **Use a wide register-restore gadget.** `setcontext`-style routines (and the `setcontext`/`swapcontext` family) load *many* registers, including `rdx` on suitable glibc versions, from a memory block pointed to by a single controlled register. This subsumes ret2csu — see [setcontext-magic-gadget-pivot](setcontext-magic-gadget-pivot.md).

3. **Find a residual CSU-like gadget in the target.** Some binaries still contain a similar `mov reg, regN; call [...]` epilogue from other static objects; disassemble the actual target rather than assuming it is gone.

```
# conceptual: prefer a single powerful gadget over the old CSU pair
[ leak libc base ]              # required since gadgets now live in libc
[ pop rdi; ret ] -> &ctx        # point at attacker-built register block
[ setcontext+off ]             # bulk-load rdx/rsi/rdi/rsp from the block
```

??? example "Why the third argument was the whole point"
    Calls like `mprotect(addr, len, PROT_RWX)` and `write(fd, buf, n)` need `rdx`. The classic CSU gadget's value was that it set `rdx` without a dedicated `pop rdx`. Modern chains replace that single trick with either a libc `pop rdx` gadget (after a leak) or a one-shot context loader.

!!! warning "Version and build specifics"
    The presence/absence of `__libc_csu_init`, the exact `setcontext` register layout, and any residual gadgets are **strictly version- and build-dependent**. Always enumerate gadgets in the *actual* target image; do not assume offsets.

## Detection

- Not a bug itself — detect the underlying overflow (ASan, stack canaries) and the ROP chain at runtime via CFI / Intel CET shadow stack + IBT.
- Indirect transfers into `setcontext`/`swapcontext` from non-standard call sites, or chains that load `rdx` then immediately invoke `mprotect`, are suspicious telemetry.

## Mitigation

- The glibc 2.34 hardening itself is the mitigation for the *classic* gadget — keep libc current.
- **PIE + ASLR** so libc/binary gadget addresses require a leak.
- **Intel CET (shadow stack + IBT)** and compiler CFI break ROP returns and the indirect calls these chains depend on.
- **Full RELRO** and `seccomp` to constrain what a recovered argument-load buys (e.g. block `mprotect`).

## References

- [ir0nstone — CSU Hardening (ret2csu)](https://ir0nstone.gitbook.io/notes/binexp/stack/ret2csu/csu-hardening)
- [Red Hat Developer — Why glibc 2.34 removed libpthread (startup reorganization)](https://developers.redhat.com/articles/2021/12/17/why-glibc-234-removed-libpthread)
- [bminor/glibc — csu/libc-start.c (glibc-2.34 tag)](https://github.com/bminor/glibc/blob/glibc-2.34/csu/libc-start.c)
- [HackTricks — Ret2csu](https://book.hacktricks.wiki/en/binary-exploitation/rop-return-oriented-programing/ret2csu.html)

See also: [ret2csu](ret2csu.md), [setcontext-magic-gadget-pivot](setcontext-magic-gadget-pivot.md), [ret2mprotect](ret2mprotect.md), [one-gadget](one-gadget.md).
