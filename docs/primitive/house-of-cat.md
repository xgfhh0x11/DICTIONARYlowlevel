# House of Cat

> Modern-glibc FSOP reaching `_IO_wfile_seekoff` via `_IO_wfile_jumps`, giving an arbitrary call without defeating pointer guard.

## Mechanism

House of Cat is a modern-glibc FSOP technique (a descendant of House of Apple 2 / House of
Emma) that reaches `_IO_wfile_seekoff` via the `_IO_wfile_jumps` wide-IO vtable. Unlike
`house-of-emma`, it avoids the TLS-based pointer-guard (`PTR_DEMANGLE`) because the
`_IO_wfile_seekoff` → `_IO_switch_to_wget_mode` path passes through `_IO_WOVERFLOW` on
attacker-controlled `_wide_data`.

!!! note
    It targets the modern (glibc 2.35+ era) world where `__malloc_hook`/`__free_hook` are
    gone. Like House of Apple it survives the main-vtable range check by using a legitimate
    `_IO_wfile_jumps` pointer (at an offset) and abuses the **unvalidated wide vtable**.

## Walkthrough

Trigger the FSOP chain at exit:
`exit()` → `__run_exit_handlers` → `_IO_cleanup` → `_IO_flush_all_lockp` →
`_IO_wfile_seekoff` → `_IO_switch_to_wget_mode` → `_IO_WOVERFLOW`.

Set the FILE's vtable to `_IO_wfile_jumps + 0x10` so the dispatch lands on
`_IO_wfile_seekoff`, then control the wide-IO fields so the final indirect call resolves to
a chosen function with a controlled argument. One writeup gives the effective gadget as:

```
rax1 = [rdi + 0xa0]      ; fp->_wide_data
rdx  = [rax1 + 0x20]     ; controlled arg / RDX
rax2 = [rax1 + 0xe0]     ; _wide_data->_wide_vtable
call [rax2 + 0x18]       ; _wide_vtable function pointer
```

This gives an arbitrary function call with a controlled argument, used to invoke
`setcontext`-style SROP (for seccomp/ORW) or `system` directly.

!!! warning
    The FILE-layout offsets (`_wide_data` at `0xa0`, vtable `+0x10`, etc.) are taken from a
    specific glibc build; verify against the exact target libc.

## Mitigation

Chosen precisely when Emma-style `_IO_cookie` paths are blocked by pointer mangling.
Hardening that validates `_wide_data->_wide_vtable`, or CFI on IO dispatch, breaks it.
Detection: a FILE whose vtable points mid-way into `_IO_wfile_jumps` (e.g. `+0x10`) with a
`_wide_data` outside libc.

## References

- [House_of_cat — Ya0rk の Blog](https://ya0rk.github.io/2024/08/01/House-of-cat/)
