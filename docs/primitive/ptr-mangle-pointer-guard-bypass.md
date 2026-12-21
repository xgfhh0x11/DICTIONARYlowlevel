# PTR_MANGLE / pointer guard bypass

> Recover glibc's `pointer_guard` (at `fs:0x30`) so that mangled function pointers — exit handlers, TLS destructors, `_IO` callbacks — can be forged despite PTR_MANGLE protection.

## Mechanism

!!! note "The invariant"
    glibc protects certain stored function pointers with **pointer mangling**. The `PTR_MANGLE` macro transforms a pointer before it is written to writable memory, and `PTR_DEMANGLE` reverses the transform just before the pointer is used (e.g. `call`ed). On x86-64 the scheme is:

    - `PTR_MANGLE(p)` = `rol( p XOR guard, 0x11 )` — XOR with the secret `pointer_guard`, then rotate left 17 bits.
    - `PTR_DEMANGLE(p)` = `( ror(p, 0x11) ) XOR guard` — rotate right 17, then XOR.

    The secret `guard` lives in the Thread Control Block at `fs:0x30`, initialized from kernel-supplied entropy (`AT_RANDOM`) at process start. The security boundary is: an attacker who corrupts a mangled pointer slot (e.g. via heap overflow into `__exit_funcs` or a TLS `dtor_list`) cannot predict what cleartext address their bytes will demangle to, so they cannot aim control flow.

    That boundary collapses if the attacker learns `guard`. Because XOR and rotation are exactly invertible, **one** leaked (mangled, known-cleartext) pair fully reveals the secret:

    `guard = ror(mangled, 0x11) XOR known_plaintext_pointer`

    From then on the attacker can mangle *any* target address themselves and write a forged pointer that demangles to it.

## Walkthrough

High-level recovery from a single leak (e.g. an arbitrary read of a mangled `_dl_fini` entry inside `initial`/`__exit_funcs`, whose cleartext address is computable from a libc base leak):

```
# pseudo-recovery, conceptual
guard   = ror(leaked_mangled_ptr, 0x11) ^ libc_base + dl_fini_offset
# now forge any pointer:
forged  = rol(target_addr ^ guard, 0x11)
```

A common chain pairs this with [exit-handler-hijack-via-ptr-mangle-bypass](exit-handler-hijack-via-ptr-mangle-bypass.md): overwrite an `exit_function` slot with `forged`, so that on `exit()` glibc demangles it back to `target_addr` and calls it.

??? example "The NULL/known-cookie shortcut"
    If the guard can be zeroed or set to a known value (e.g. an arbitrary write nulls `fs:0x30`, or an old/weak initialization), mangling degenerates to a pure rotation. Then no leak is needed at all — the attacker simply pre-rotates the target:

    `forged = rol(target_addr, 0x11)`   (when guard == 0)

!!! warning "Scope and caveats"
    - Only *some* glibc pointers are mangled (exit handlers, `tls_dtor_list`, certain `jmp_buf`/`__libc_start_main` callbacks). GOT entries, vtables, and most heap function-pointers are **not** mangled — those are attacked directly without this step.
    - The rotate amount (`0x11`) and the `fs:0x30` offset are x86-64 specifics; other architectures differ. Treat exact offsets as version/arch-dependent.
    - Historically, **CVE-2013-4788** showed PTR_MANGLE was ineffective for statically linked binaries whose guard was left at a fixed/zero value at startup.

## Detection

- Anomalous reads of TCB-adjacent memory (`fs:0x30`) or of libc exit-handler structures shortly before a process calls into an unexpected address from `__run_exit_handlers`/`__call_tls_dtors`.
- Crashes/control-flow transfers landing on attacker data with a value consistent with `rol(x,0x11)` patterns; EDR can flag indirect calls whose target is in a writable mapping.
- Stack/heap canary and ASan instrumentation catching the upstream overflow that corrupts the mangled slot.

## Mitigation

- **Keep ASLR/PIE strong and avoid info leaks** — without a libc-base + known-plaintext leak the guard cannot be recovered.
- Ensure `pointer_guard` is properly seeded (modern glibc; the CVE-2013-4788 static-binary regression is fixed).
- **Full RELRO** and hardened allocators reduce the corruption primitives that reach mangled slots.
- **Intel CET shadow stack / IBT** and CFI break the eventual indirect call even if a pointer is forged.

## References

- [InfoSect — Bypassing Pointer Guard in Linux's glibc](https://blog.infosectcbr.com.au/2020/04/bypassing-pointer-guard-in-linuxs-glibc.html)
- [binholic — Notes on abusing exit handlers, bypassing pointer mangling and glibc ptmalloc hooks](https://m101.github.io/binholic/2017/05/20/notes-on-abusing-exit-handlers.html)
- [CVE-2013-4788 — eglibc PTR_MANGLE weakness (hmarco.org)](https://hmarco.org/bugs/CVE-2013-4788.html)
- [HackTricks — Libc Protections](https://book.hacktricks.wiki/en/binary-exploitation/common-binary-protections-and-bypasses/libc-protections.html)

See also: [exit-handler-hijack-via-ptr-mangle-bypass](exit-handler-hijack-via-ptr-mangle-bypass.md), [address-leak](address-leak.md), [arbitrary-write-primitive](arbitrary-write-primitive.md).
