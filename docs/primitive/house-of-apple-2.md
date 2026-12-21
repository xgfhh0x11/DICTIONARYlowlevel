# House of Apple 2

> Set a forged FILE's vtable to the in-range `_IO_wfile_jumps` and trigger `_IO_wfile_overflow` so `_IO_wdoallocbuf` dereferences an attacker-controlled `_wide_data->_wide_vtable`, giving a controlled call without hooks.

## Mechanism

!!! note
    `_IO_wfile_jumps` is a legitimate libc vtable inside `__libc_IO_vtables`, so a
    forged FILE pointing at it **passes** the glibc 2.24+ `_IO_vtable_check` range
    test. Driving `_IO_OVERFLOW` then dispatches `_IO_wfile_overflow`, which calls
    `_IO_wdoallocbuf`, which expands `_IO_WDOALLOCATE(fp)` →
    `fp->_wide_data->_wide_vtable->__doallocate(fp)`. The crucial point: the
    secondary `_wide_data` pointer and its `_wide_vtable` are attacker-controlled
    heap data and are **not** subject to the vtable range check. A `_wide_vtable`
    whose `__doallocate` slot is `system` (with the FILE arranged so the argument is
    `"/bin/sh"`) yields a controlled call — the dominant modern FSOP technique,
    needing no `__malloc_hook`/`__free_hook`.

## Walkthrough

Reachable path (glibc `libio/wfileops.c`, `wgenops.c`):

```c
wint_t _IO_wfile_overflow (FILE *f, wint_t wch) {
  if (f->_wide_data->_IO_write_base == NULL) _IO_wdoallocbuf (f);
}
void _IO_wdoallocbuf (FILE *fp) {
  if (fp->_wide_data->_IO_buf_base) return;
  if (!(fp->_flags & _IO_UNBUFFERED))
    if ((wint_t) _IO_WDOALLOCATE (fp) != WEOF) return;  /* _wide_vtable->__doallocate */
}
```

Conceptual recipe:

1. Leak libc (usually a heap address too).
2. Forge a FILE: `_flags` clear of `_IO_UNBUFFERED` (and often beginning with a
   shell-string), buffer fields set so the overflow path runs,
   `vtable = &_IO_wfile_jumps` ([io-vtable-check-bypass.md](io-vtable-check-bypass.md)).
3. Point `_wide_data` at controlled memory (`_IO_buf_base`/`_IO_write_base == NULL`).
4. Set `_wide_data->_wide_vtable` to a fake table whose `__doallocate` slot is
   `system`/one_gadget.
5. Insert into the IO chain (largebin attack on `_IO_list_all`, or overwrite
   `stdout`/`stderr`) and trigger flush via `exit`/`__malloc_assert`/`fflush`
   ([fsop-via-io-list-all-io-flush-all-lockp.md](fsop-via-io-list-all-io-flush-all-lockp.md)).

!!! warning
    `_wide_data` field offsets and the `_wide_vtable` slot index vary by glibc; some
    2.36+ hardening guards parts of the wide path. Verify per target libc.

## Detection

- A FILE on the flush list using `_IO_wfile_jumps` with a heap-pointing `_wide_vtable`.
- Indirect call from `_IO_wdoallocbuf`/`_IO_WDOALLOCATE` to a non-allocator address.
- Largebin/`_IO_list_all` writes preceding process teardown.

## Mitigation

- Extend vtable validation to the secondary `_wide_vtable` (the historical gap);
  CFI over the wide-data call.
- Safe-linking / bin-integrity hardening to deny the `_IO_list_all` write.
- ASLR and info-leak prevention.

## References

- [关于 House of Apple 的学习总结 — ZIKH26](https://zikh26.github.io/posts/19609dd.html)
- [HTB University CTF — FSOP advanced heap & FILE struct exploitation (Medium)](https://medium.com/@omarelsayed161/htb-universty-ctf-fsop-advanced-heap-file-struct-exploitation-64fc646bd6d6)
