# Fake vtable

> Overwriting a vtable pointer so the next virtual/handler call dispatches to attacker code.

## Mechanism

Both C++ objects and glibc `_IO_FILE_plus` resolve method/handler calls indirectly
through a **vtable pointer** stored as the first qword of the object. Overwriting that
pointer to aim at an attacker-controlled table of function pointers (or into an
existing table) means the next virtual/handler dispatch transfers control to an
attacker-chosen address. This is the shared primitive underpinning both COOP (C++
objects) and FSOP (`_IO_FILE`).

!!! warning
    On glibc >= 2.24 a *fully* forged table is blocked by `IO_validate_vtable`, which
    checks the vtable pointer lies inside the read-only `__libc_IO_vtables` section.
    The practical variant points the vtable at an **existing valid** vtable whose
    slot does something useful (a "found" vtable rather than a forged one).

## Walkthrough

Generic layout and overwrite:

```c
// Object/FILE layout:  [ vptr ] -> [ fn0, fn1, fn2, ... ]
fake_obj->vptr = &fake_vtable;                 // pre-2.24, or any controlled table
fake_vtable[__overflow_slot] = target_func;    // one_gadget / system / _IO_str_overflow
// Dispatch  obj->method()  /  _IO_OVERFLOW(fp)  ->  calls target_func
```

The post-2.24 check:

```c
uintptr_t off = (char*)vtable - __start___libc_IO_vtables;
if (__glibc_unlikely(off >= __stop___libc_IO_vtables - __start___libc_IO_vtables))
    _IO_vtable_check();           // aborts on out-of-range vtable
```

The bypass points `vptr` at a legitimate in-range vtable such as `_IO_str_jumps`,
whose `__overflow` slot is `_IO_str_overflow`. That function calls
`(*fp->_s._allocate_buffer)(new_size)`; forging `_allocate_buffer = system` and
`new_size = "/bin/sh"` turns the dispatch into `system("/bin/sh")` — all through a
valid, in-bounds vtable.

## Mitigation

`IO_validate_vtable` (glibc >= 2.24) blocks out-of-section tables; clang CFI vcall
checks and vtable-pointer integrity (PAC-signed vptrs) defeat the C++ form. The
in-range `_IO_str_jumps` trick survives the simple bounds check.

## References

- [CTF-Wiki: FSOP / FILE vtable hijack](https://ctf-wiki.mahaloz.re/pwn/linux/io_file/fsop/)
- [faraz.faith: FSOP & _IO_str_overflow walkthrough](https://faraz.faith/2020-10-13-FSOP-lazynote/)
