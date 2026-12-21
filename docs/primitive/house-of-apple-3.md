# House of Apple 3

> Forge a "cookie" FILE with the in-range `_IO_cookie_jumps` vtable so its handler calls through the attacker-controlled `_IO_cookie_io_functions_t` pointers, yielding a controlled call.

## Mechanism

!!! note
    `fopencookie` streams use the vtable `_IO_cookie_jumps`, which also lives inside
    `__libc_IO_vtables` and therefore **passes** the `_IO_vtable_check` range test.
    Its handlers (`_IO_cookie_read/write/seek/close`) call through the
    `_IO_cookie_io_functions_t` function pointers embedded in the cookie FILE,
    passing the FILE's `__cookie` value as the first argument. Those function
    pointers are attacker-controlled heap data and are not range-checked, so a forged
    cookie FILE yields a controlled call with a controlled argument. The boundary
    crossed is the same as House of Apple 2 (secondary dispatch the vtable check does
    not cover) — but via the cookie path. Caveat: in modern glibc the cookie pointers
    are `PTR_DEMANGLE`'d, so the attacker generally also needs the TLS
    `pointer_guard`, which is why House of Apple 2 (no guard required) is usually
    preferred.

## Walkthrough

Conceptual recipe:

1. Leak libc; if pointer mangling is in effect, also leak/forge the `pointer_guard`.
2. Forge a fake cookie FILE with `vtable = &_IO_cookie_jumps`
   ([io-vtable-check-bypass.md](io-vtable-check-bypass.md)).
3. Set `__cookie` (the call's first argument) to a `"/bin/sh"` pointer (or desired arg).
4. Place the (mangled, if required) `system`/one_gadget pointer at the matching
   cookie-function offset.
5. Insert the FILE into the IO chain and trigger flush/close via teardown
   ([fsop-via-io-list-all-io-flush-all-lockp.md](fsop-via-io-list-all-io-flush-all-lockp.md)).

!!! warning
    Whether the cookie pointers are mangled, and the exact offsets, depend on glibc
    version; verify per target. A standalone "Apple 3" writeup is harder to source
    than Apple 2 — the underlying cookie-jumps primitive is well documented.

## Detection

- A stream carrying `_IO_cookie_jumps` that was not created by `fopencookie`.
- Cookie function pointers that demangle to libc `system`/`exec*`.
- `__cookie` values containing shell strings or heap pointers used as arguments.

## Mitigation

- Keep and strengthen pointer mangling on cookie functions; protect `pointer_guard`.
- CFI over the cookie dispatch; FILE-chain integrity hardening as for Apple 2.
- ASLR and info-leak prevention.

## References

- [House of Emma (explains `_IO_cookie_jumps` cookie io-functions) — 4xura](https://4xura.com/binex/pwn-heap-exploitation-house-of-emma/)
- [关于 House of Apple 的学习总结 — ZIKH26](https://zikh26.github.io/posts/19609dd.html)
