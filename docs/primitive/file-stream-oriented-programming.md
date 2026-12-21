# File Stream Oriented Programming (FSOP)

> Hijack control flow by forging glibc FILE structures flushed on exit.

## Mechanism

Every open `FILE` (`struct _IO_FILE_plus`) is linked via its `_chain` field into a
global list headed by **`_IO_list_all`**. On `exit()`, `abort()`, or return from
`main`, glibc calls `_IO_flush_all_lockp`, which walks that list and calls
`_IO_OVERFLOW(fp, EOF)` — an indirect call through `fp->vtable->__overflow`. FSOP
overwrites `_IO_list_all` (or an existing FILE) to point at a **fake `_IO_FILE_plus`
+ fake vtable**, so the flush dispatches into an attacker-chosen function.

!!! note
    FSOP turns a single write to `_IO_list_all` (or a UAF'd FILE) into code execution
    at process teardown, without needing a return-address overwrite or a live call
    site after the bug.

## Walkthrough

The trigger condition inside `_IO_flush_all_lockp`:

```c
if (((fp->_mode <= 0 && fp->_IO_write_ptr > fp->_IO_write_base))
    && _IO_OVERFLOW (fp, EOF) == EOF)   // indirect call: fp->vtable[__overflow]
```

So the fake file must satisfy `_mode <= 0` and `_IO_write_ptr > _IO_write_base`.
Typical forged offsets:

```c
// _IO_write_base @ 0x20, _IO_write_ptr @ 0x28, _mode @ 0xc0, vtable @ 0xd8
fake->_IO_write_base = 0;
fake->_IO_write_ptr  = 1;     // ptr > base
fake->_mode          = 0;     // <= 0
fake->vtable         = target_vtable;
```

On glibc >= 2.24 a *forged* vtable is blocked by `IO_validate_vtable`. The standard
bypass points the vtable at an in-range valid table such as `_IO_str_jumps`, whose
`__overflow` slot (`_IO_str_overflow`) calls
`(*fp->_s._allocate_buffer)(new_size)`; forging `_allocate_buffer = system` and
`new_size = "/bin/sh"` yields `system("/bin/sh")` — all through a valid vtable.

## Mitigation

`IO_validate_vtable` (>= 2.24) blocks out-of-section vtables; later glibc hardened
`_IO_str`/`_IO_wstr` jumps. Pointer guarding of `_IO_list_all` and CFI on the
indirect `__overflow` call raise the bar.

## References

- [CTF-Wiki: FSOP](https://ctf-wiki.mahaloz.re/pwn/linux/io_file/fsop/)
- [faraz.faith: FSOP & _IO_str_overflow walkthrough](https://faraz.faith/2020-10-13-FSOP-lazynote/)
