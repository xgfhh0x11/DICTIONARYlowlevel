# _IO_wfile_jumps

> Set a forged FILE's vtable to the in-range `_IO_wfile_jumps` and trigger `_IO_wfile_overflow` so `_IO_wdoallocbuf` dereferences an attacker-controlled `_wide_data->_wide_vtable` (House of Apple 2).

## Mechanism

!!! note
    `_IO_wfile_jumps` is the vtable for wide-character file streams and lives inside
    `__io_vtables`, so a forged FILE pointing at it **passes** the glibc 2.24 range check.
    Triggering `_IO_wfile_overflow` runs: if the wide write buffer is unallocated
    (`fp->_wide_data->_IO_buf_base == NULL`) it calls `_IO_wdoallocbuf(f)`, which invokes
    the macro `_IO_WDOALLOCATE(fp)` → it dereferences
    `fp->_wide_data->_wide_vtable->__doallocate`. The crucial point: `_wide_data` and its
    secondary `_wide_vtable` are **not** subject to the `_IO_vtable_check` range test. A
    fully attacker-controlled `_wide_vtable` whose `__doallocate` slot is `system` (with the
    FILE/buffer arranged so the argument is `"/bin/sh"`) yields an arbitrary call — this is
    the core of House of Apple 2, the dominant modern FSOP technique.

## Walkthrough

The reachable path (glibc `libio/wfileops.c`, `wgenops.c`):

```c
wint_t _IO_wfile_overflow (FILE *f, wint_t wch) {
  ...
  if (f->_wide_data->_IO_write_base == NULL) {
    _IO_wdoallocbuf (f);                     /* if wide buffer unallocated */
    ...
  }
}

void _IO_wdoallocbuf (FILE *fp) {
  if (fp->_wide_data->_IO_buf_base) return;
  if (!(fp->_flags & _IO_UNBUFFERED))
    if ((wint_t) _IO_WDOALLOCATE (fp) != WEOF)   /* -> _wide_vtable->__doallocate */
      return;
  ...
}
/* _IO_WDOALLOCATE(fp) == fp->_wide_data->_wide_vtable->__doallocate(fp) */
```

House of Apple 2 recipe:

1. Forge a FILE with `vtable = &_IO_wfile_jumps` (in range; passes the check, see
   [io-vtable-check-bypass.md](io-vtable-check-bypass.md)).
2. Set `_flags` so `_IO_UNBUFFERED` is clear and the overflow/`_wdoallocbuf` path runs;
   set `_wide_data` to a controlled region with `_IO_buf_base == NULL` and
   `_IO_write_base == NULL`.
3. Point `_wide_data->_wide_vtable` at a fake table whose `__doallocate` entry is `system`,
   and place a pointer to `"/bin/sh"` where `fp` (the first arg) makes the call useful
   (commonly via the `_flags` field overlapping `"  sh;"` style strings).
4. Trigger via `_IO_flush_all_lockp` on `exit`/abort
   ([fsop-via-io-list-all-io-flush-all-lockp.md](fsop-via-io-list-all-io-flush-all-lockp.md)).

!!! warning
    Field offsets of `_wide_data` and the `_wide_vtable` slot index vary across glibc
    versions; verify against the target libc. Some 2.36+ hardening pointer-guards parts of
    the wide path.

## Detection

- Indirect call from `_IO_wdoallocbuf`/`_IO_WDOALLOCATE` to a non-allocator address.
- A FILE on the flush list using `_IO_wfile_jumps` with a heap-pointing `_wide_vtable`.

## Mitigation

- The 2.24 range check does not cover `_wide_vtable`; later glibc adds guarding to parts
  of the wide path. CFI over the secondary vtable call is the structural fix.

## References

- [glibc libio/wfileops.c (_IO_wfile_overflow, _wide_data)](https://elixir.bootlin.com/glibc/latest/source/libio/wfileops.c)
- [glibc libio/wgenops.c (_IO_wdoallocbuf, _IO_WDOALLOCATE)](https://elixir.bootlin.com/glibc/latest/source/libio/wgenops.c)
- [angry-FSROP: Bypassing vtable Check in glibc — kylebot](https://blog.kylebot.net/2022/10/22/angry-FSROP/)
