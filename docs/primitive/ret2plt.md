# ret2plt

> Return into a binary's Procedure Linkage Table to invoke an *imported* libc function (e.g. `system`, `puts`) at its known, non-randomized PLT stub — calling libc without first leaking the libc base.

## Mechanism

!!! note "The invariant"
    A dynamically linked program does not contain `system`, `puts`, etc. directly; it calls them through small stubs in the **PLT** (Procedure Linkage Table). Each PLT stub jumps through the corresponding **GOT** (Global Offset Table) entry, which the dynamic loader fills in (lazily or eagerly) with the function's real libc address.

    The key asymmetry: in a **non-PIE** binary, the PLT and GOT live at *fixed* addresses baked into the executable, even though libc itself is ASLR-randomized. So an attacker who controls the return address can `ret` straight into `puts@plt` or `system@plt` and the program's own loader resolves the actual libc target — **no libc base leak is required** to *call* an already-imported function. The boundary is crossed because the PLT exposes a stable, attacker-reachable entry point to powerful libc functionality.

    Two common uses follow from this:

    - **Direct call**: if `system` (or another useful function) is imported, return into `system@plt` with a controlled first argument (e.g. a `/bin/sh` string already in the binary).
    - **Leak primitive**: call `puts@plt(puts@got)` to print the runtime value of a GOT entry, which *equals* the libc address of `puts` — yielding a libc base leak for a follow-on [ret2libc](ret2libc.md). See also [ret2plt-aslr-bypass](ret2plt-aslr-bypass.md) and [ret2got](ret2got.md).

## Walkthrough

```python
# conceptual, non-PIE x86-64
# (a) direct: call an imported system("/bin/sh")
rop  = b'A'*offset
rop += p64(pop_rdi) + p64(binsh_addr)   # arg1 = "/bin/sh" string in the binary
rop += p64(plt_system)                  # ret into system@plt

# (b) leak: make puts print its own GOT (libc) address, then return to main
rop  = b'A'*offset
rop += p64(pop_rdi) + p64(got_puts)     # arg1 = &puts@got
rop += p64(plt_puts)                    # puts(puts@got) -> prints libc addr of puts
rop += p64(main_addr)                   # loop back to overflow again with libc base known
```

??? example "Why no leak is needed for (a)"
    The PLT stub address is part of the *executable's* fixed layout (non-PIE). Calling it triggers the loader's normal resolution path, so the attacker rides the program's own dynamic linking instead of computing a libc address themselves.

!!! warning "Limits"
    - Only functions the target **imports** have a PLT stub. To call an *un-imported* function you still need a libc base (then [ret2libc](ret2libc.md)) or [ret2dlresolve](ret2dlresolve.md).
    - **PIE** randomizes the PLT/GOT too, so this requires a prior leak of the binary base.
    - Three-argument calls still need `rdx` control (see [ret2csu](ret2csu.md)).

## Detection

- A GOT/PLT-resolved libc function (e.g. `system`, `execve`) invoked from an unexpected call site / with an attacker-shaped argument is a strong signal; EDR can correlate the spawn of `/bin/sh` with a preceding overflow.
- `puts`/`write` printing the contents of a `.got` address (the leak pattern) shows up as anomalous output of pointer-sized data.
- Stack canaries / ASan catch the upstream overflow.

## Mitigation

- **PIE + ASLR** randomizes the PLT/GOT so the stubs are not at known addresses without a leak.
- **Full RELRO** resolves and read-only-maps the GOT at startup, blunting the related GOT-overwrite variants ([got-overwrite](got-overwrite.md)).
- **Intel CET shadow stack / IBT** and CFI break the ROP return into the PLT.
- Minimize imported dangerous functions; `seccomp` to constrain what a reached function can do.

## References

- [Ret2PLT (manjoos pwn notes)](https://manjoos.gitbook.io/pwn/.text/stack/ret2plt)
- [ret2plt — ASLR Bypass via PLT/GOT Leak (Ian.nl)](https://ian.nl/blog/ret2plt-advanced-aslr-bypass)
- [sharkmoos — Binary Exploitation: Exploiting Ret2Libc](https://sharkmoos.medium.com/binary-exploitation-exploiting-ret2libc-328eefb0421b)

See also: [ret2libc](ret2libc.md), [ret2plt-aslr-bypass](ret2plt-aslr-bypass.md), [ret2got](ret2got.md), [ret2dlresolve](ret2dlresolve.md), [got-overwrite](got-overwrite.md).
