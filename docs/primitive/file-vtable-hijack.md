# FILE vtable hijack (_IO_validate_vtable bypass)

> Point a FILE's vtable at a *legitimate* in-range jump table (e.g. `_IO_str_jumps`) so it passes glibc's `_IO_validate_vtable` section check, while its handler reaches an attacker-controlled secondary call.

## Mechanism

!!! note
    glibc 2.24 added `_IO_vtable_check` / `IO_validate_vtable`: before any vtable
    dispatch, the FILE's `vtable` pointer must lie inside the read-only
    `__libc_IO_vtables` section (`vtable - __start___libc_IO_vtables <` section
    size), else the slow path aborts via `__libc_fatal`. The security boundary is
    "only blessed vtables may be called." The bypass does **not** forge a brand-new
    vtable; it reuses a *real* in-range table whose handler then performs a second,
    **unchecked** indirect call through an attacker-controlled field of the FILE.
    For example `_IO_str_jumps`→`_IO_str_overflow` calls the allocator pointer at
    `fp+0xe0`, and `_IO_str_finish` calls `fp+0xe8`; the wide table
    `_IO_wfile_jumps` reaches `_wide_data->_wide_vtable` (House of Apple 2). The
    range check passes because the *primary* vtable is legitimate; control flow is
    stolen at the *secondary* dispatch the check never covers.

## Walkthrough

Reachable shape (glibc `libio/strops.c`, `genops.c`):

```c
/* _IO_str_overflow effectively calls: */
new_buf = (char *) (*((_IO_strfile *) fp)->_s._allocate_buffer) (new_size);
/* _allocate_buffer lives at fp+0xe0, not range-checked */
```

Conceptual recipe:

1. Leak libc; compute `&_IO_str_jumps` (in range, passes the check).
2. Set the forged/corrupted FILE's `vtable = &_IO_str_jumps`.
3. Arrange the operation/flush so `_IO_str_overflow` (or `_IO_str_finish`) is the
   dispatched slot.
4. Set the embedded function pointer (`fp+0xe0` / `fp+0xe8`) to `system`/one_gadget
   and shape the arg (e.g. a `"/bin/sh"` pointer).
5. Trigger via the FILE-flush path
   ([fsop-via-io-list-all-io-flush-all-lockp.md](fsop-via-io-list-all-io-flush-all-lockp.md)).

!!! warning
    Field offsets and the exact reachable handler vary by glibc version; later
    releases hardened parts of the `_IO_str`/wide paths. Verify against target libc.

## Detection

- A heap-resident FILE carrying `_IO_str_jumps`/`_IO_wfile_jumps` that the program
  never created as a string/wide stream.
- Secondary dispatch (`fp+0xe0`, `_wide_vtable`) pointing outside `.text`.
- `__libc_fatal`/abort firing on a failed vtable check (probing indicator).

## Mitigation

- Keep `__libc_IO_vtables` read-only (already enforced) and extend validation to
  secondary dispatch pointers.
- CFI / `-fcf-protection` over libio indirect calls.
- ASLR and info-leak prevention; harden the `_IO_str`/wide overflow handlers.

## References

- [FILE Structure Exploitation ("vtable" check bypass) — Dhaval Kapil](https://dhavalkapil.com/blogs/FILE-Structure-Exploitation/)
- [Use of IO_FILE under glibc 2.24 — CTF Wiki](https://ctf-wiki.mahaloz.re/pwn/linux/io_file/exploit-in-libc2.24/)
