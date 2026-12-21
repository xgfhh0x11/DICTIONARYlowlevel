# House of Apple

> FSOP via the unvalidated wide-character IO vtable (`_IO_wfile_jumps`), reaching control flow on modern glibc without hooks.

## Mechanism

House of Apple 2 abuses the wide-character IO path to defeat the vtable validation glibc
added in 2.24+. That check restricts a FILE's main `_IO_jump_t` vtable to the
`__libc_IO_vtables` range but does **not** validate the secondary
`_wide_data->_wide_vtable`. Pointing a controllable FILE's vtable at the legitimate
`_IO_wfile_jumps` passes the range check, then an IO flush dispatches into
`_IO_wfile_overflow` → `_IO_wdoallocbuf` → `_IO_WDOALLOCATE`, which calls through the
unvalidated wide vtable.

!!! note
    This yields control of `$rip` with the first argument equal to the FILE pointer, and
    needs no `__malloc_hook`/`__free_hook`. Sources report it working across glibc
    2.23–2.35+. House of Apple 1 is a lighter variant achieving an arbitrary write via
    `_IO_wstrn_overflow`.

## Walkthrough

Corrupt or forge a FILE (commonly `stdout`, or a fake FILE chained into `_IO_list_all`) so
that on the `_IO_flush_all_lockp` walk at exit the `_IO_wfile_overflow` path is taken:

- `fp->vtable = _IO_wfile_jumps` (passes the vtable range check)
- `fp->_mode = 0` and `fp->_IO_write_ptr > fp->_IO_write_base` (so `_IO_OVERFLOW` fires)
- `fp->_flags`: `UNBUFFERED (0x2)` set; `NO_WRITES (0x8)` and `CURRENTLY_PUTTING (0x800)` clear
- `fp->_wide_data` → controlled memory, with `_wide_data->_IO_write_base = 0` and
  `_wide_data->_IO_buf_base = 0` (forces the wide allocate path)
- `_wide_data->_wide_vtable` → fake vtable with `system` at the `doallocate` slot

Result: `_IO_WDOALLOCATE(fp)` calls the `doallocate` pointer with `$rdi = fp`, so a
`"/bin/sh"` placed at the start of the FILE gives a shell.

!!! warning
    All struct offsets (vtable at `0xd8`, the `doallocate` slot, etc.) are build/version
    specific and must be re-derived against the exact target libc.

## Mitigation

The technique exists because the 2.24 hardening validates only the main vtable, not the
wide vtable. Any check that validates `_wide_data->_wide_vtable`, or CFI on IO dispatch,
breaks it. Defensive detection: a `_wide_data` pointing outside expected libc/heap regions,
or `vtable == _IO_wfile_jumps` on a FILE whose `_mode`/`_flags` are inconsistent with
normal wide-stream use.

## References

- [House of Apple 2 学习总结 — ZIKH26's Blog](https://zikh26.github.io/posts/19609dd.html)
- [glibc 2.35 pwn — house of apple v2 — hornos3 / CoLin's BLOG](https://hornos3.github.io/2023/03/20/glibc-2-35-pwn%E2%80%94%E2%80%94house-of-apple-v2-%E7%A4%BA%E4%BE%8B%E7%A8%8B%E5%BA%8F/)
