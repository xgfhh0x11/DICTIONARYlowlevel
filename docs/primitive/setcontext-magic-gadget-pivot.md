# setcontext magic gadget pivot

> glibc's `setcontext()` reloads the entire general-purpose register file — including `rsp` and `rip` — from a `ucontext_t` whose pointer the attacker already controls, turning one hijacked call into a full register-control and stack-pivot "magic gadget."

## Mechanism

!!! note "Invariant abused: setcontext is a trusted, total register-restore routine fed an untrusted pointer"
    `setcontext()` exists to implement userspace context switching: it takes a
    pointer to a `ucontext_t` and restores the saved machine state from it,
    ending by transferring control to the saved instruction pointer. Conceptually
    it is a hand-written assembly routine that loads each callee/argument register
    from a fixed offset of the structure, loads a new `rsp` from the saved stack
    pointer, pushes the saved `rip`, and `ret`s into it.

    The bug class is not in `setcontext` itself — it is that an attacker who has
    already corrupted a function pointer (a FILE vtable slot, `__free_hook`,
    `__malloc_hook`, an exit handler, a GOT entry) can point control flow *into*
    `setcontext` while also controlling the **pointer argument** it reads. The
    register holding that pointer differs by glibc version:

    - **older glibc:** the context pointer is taken from `rdi` (entry point at
      the function's start).
    - **glibc ≥ 2.29:** the commonly used entry is `setcontext+61`, which expects
      the context pointer in `rdx` (aliases: `setcontext+61`, `setcontext+53`,
      "magic gadget").

    Because the routine loads `rsp` and then `rip` from the controlled structure,
    a single redirected call hands the attacker both a pivoted stack and an
    arbitrary first `rip` — i.e. it converts "I control one indirect call and one
    register" into "I control the whole register file and the stack," the launch
    pad for a ROP chain.

## Walkthrough

High-level reproduction following public House-of-Apple / angelboy-style FILE
writeups. The attacker has an arbitrary write and a controllable trigger that
ends in an indirect call.

1. **Stage a fake `ucontext_t`** in attacker-controlled memory (often the same
   heap region as a forged FILE structure). Populate the offsets that
   `setcontext` reads for `rsp` (point it at a fake stack / ROP chain) and for
   `rip` (point it at the first gadget, e.g. a `mov rsp` pivot or
   `syscall`-bearing gadget). Other register offsets are set to stage syscall
   arguments (`rdi`, `rsi`, `rdx`).

2. **Arrange the argument register.** On glibc ≥ 2.29 the `setcontext+61` entry
   reads the context pointer from `rdx`. FILE-stream attacks are convenient here
   because the IO call paths populate `rdx` with a pointer the attacker already
   controls, so the call `(*fp->vtable->slot)(fp)` lands with `rdx` aimed at the
   fake context.

3. **Redirect control into setcontext.** Overwrite the chosen function pointer
   (vtable slot / hook / handler) with `&setcontext+61`. When the program next
   triggers that path, `setcontext` reloads registers and `ret`s into the
   attacker's `rip`, now standing on the pivoted stack.

```text
hijacked call --> setcontext+61 --> load rsp/rip/rdi.. from *rdx --> ret
                              (attacker-chosen registers + pivoted stack)
```

??? example "Why it is preferred over a one-gadget"
    A `one-gadget` needs specific register/memory constraints to be satisfied at
    the call site, which often fail. `setcontext` sidesteps the constraint
    problem entirely: the attacker *defines* the post-call register state from
    the controlled structure, so it reliably bridges a single hijacked call to a
    full [stack pivot](stack-pivoting.md) and ROP.

## Detection

- **Control-flow anomaly:** an indirect call site (FILE vtable dispatch, a libc
  hook, an exit handler) transferring to the *middle* of `setcontext`
  (`setcontext+61`/`+53`) rather than its normal callers is highly abnormal.
  CFI/CET shadow-stack violations or `__libc_message` aborts may appear.
- **Register/stack telemetry:** post-`setcontext` execution with `rsp` pointing
  into the heap or another writable data region (a pivoted stack) instead of the
  thread stack is a strong signal; capture in cores/EDR backtraces.
- **Hook/vtable integrity:** monitoring `__free_hook`/`__malloc_hook` or FILE
  vtable pointers becoming non-null/out-of-libc-range catches the precursor
  overwrite that enables the pivot.
- Run targets under ASan/CFI in CI to catch the upstream memory-corruption
  primitive before it reaches `setcontext`.

## Mitigation

- **Intel CET shadow stack** breaks the `ret`-into-controlled-`rip` step: modern
  `setcontext` validates/uses the shadow stack, so a forged return target
  triggers a control-protection fault.
- glibc removed `__free_hook`/`__malloc_hook` (2.34) and added FILE vtable
  validation (`_IO_vtable_check`), shrinking the common ways to reach a hijacked
  call that lands in `setcontext`.
- Keep glibc current; compile with CET (`-fcf-protection`) and enable hardware
  shadow stack where available.
- The real fix is upstream: eliminate the arbitrary write / pointer overwrite
  that lets control flow be redirected at all.

## References

- [glibc — x86_64 setcontext.S (register/rsp/rip restore)](https://elixir.bootlin.com/glibc/latest/source/sysdeps/unix/sysv/linux/x86_64/setcontext.S)
- [关于 House of Apple 的学习总结 — ZIKH26 (setcontext as magic gadget in FILE attacks)](https://zikh26.github.io/posts/19609dd.html)
- [CTF-Wiki — IO FILE / FSOP exploitation paths](https://ctf-wiki.org/pwn/linux/user-mode/io-file/fsop/)
