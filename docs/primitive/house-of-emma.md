# House of Emma

> FSOP via the whitelisted `_IO_cookie_jumps` vtable, calling a pointer-guard-mangled cookie function after defeating the guard.

## Mechanism

House of Emma is an FSOP technique for glibc 2.34+ (after `__free_hook`/`__malloc_hook`
removal and with `_IO_validate_vtable` enforced). It abuses the `_IO_cookie_jumps` vtable,
which lives *inside* the whitelisted `__libc_IO_vtables` section, so pointing a stream's
vtable at `_IO_cookie_jumps` (at an offset) passes the vtable range check. The cookie-file
path calls a **pointer-guard-mangled** function pointer, so control also requires defeating
`pointer_guard`.

!!! note
    Net primitive: control of RIP with a controlled first argument (RDI). It is the chosen
    technique when the IO vtable-range check blocks plain vtable hijacking but the
    wide-vtable path of `house-of-cat` is unavailable.

## Walkthrough

A fake `struct _IO_cookie_file` is built so its `vtable` (offset `0xd8`) points to
`_IO_cookie_jumps + 0x40`, redirecting the called slot to `_IO_cookie_write`. That handler
invokes `__io_functions.write` (offset `0xf0`), a **mangled** pointer, passing `__cookie`
(offset `0xe0`) as the argument. The mangling is:

```
encrypt: rol(ptr ^ pointer_guard, 0x11, 64)
decrypt: ror(enc, 0x11, 64) ^ pointer_guard      ; pointer_guard at fs:[0x30] in TLS
```

The attacker typically uses a `large-bin-attack` to overwrite the TLS `pointer_guard` to a
known value, then mangles a one-gadget/`system` pointer accordingly and places it at offset
`0xf0`. Result: `_IO_cookie_write` calls the demangled pointer with RDI = `__cookie`.

!!! warning
    Offsets (`0xd8`/`0xe0`/`0xf0`, `_IO_cookie_jumps + 0x40`) are glibc/build dependent;
    remote exploitation may require leaking or brute-forcing the TLS `pointer_guard`.

## Mitigation

Designed to bypass `_IO_validate_vtable` (the vtable-range check); pointer-guard mangling is
the main remaining barrier. The successor `house-of-cat` reuses the vtable-offset idea to
call `_IO_wfile_seekoff` and skip the pointer-guard step entirely.

## References

- [House of Emma — Axura](https://4xura.com/binex/pwn-heap-exploitation-house-of-emma/)
