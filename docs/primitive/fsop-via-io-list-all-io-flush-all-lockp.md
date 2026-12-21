# FSOP via _IO_list_all / _IO_flush_all_lockp

> On exit/abort glibc walks the `_IO_list_all` stream chain in `_IO_flush_all_lockp` and calls `_IO_OVERFLOW` through each FILE's vtable; overwriting `_IO_list_all` to a forged FILE drives a controlled vtable call.

## Mechanism

!!! note
    File Stream Oriented Programming (FSOP) abuses glibc's normal teardown. On
    `exit()`, return from `main`, or `abort()`, `_IO_cleanup` →
    `_IO_flush_all_lockp` iterates the singly-linked `_IO_list_all` list (via each
    FILE's `_chain`) and, for any stream with pending output, calls
    `_IO_OVERFLOW(fp, EOF)` *through the vtable*. The security boundary is the
    integrity of the stream list and the vtable it dispatches. By overwriting
    `_IO_list_all` (classically with an unsorted-bin or large-bin attack) to point
    at a forged `_IO_FILE_plus` in writable memory, the attacker controls which
    object — and which vtable — gets invoked at process teardown, with no
    additional trigger needed.

## Walkthrough

Reachable condition (glibc `libio/genops.c`, `_IO_flush_all_lockp`):

```c
for (fp = (FILE *) _IO_list_all; fp != NULL; fp = fp->_chain)
  if (((fp->_mode <= 0 && fp->_IO_write_ptr > fp->_IO_write_base))
      && _IO_OVERFLOW (fp, EOF) == EOF)   /* vtable dispatch */
    result = EOF;
```

Conceptual recipe:

1. Obtain libc base and an arbitrary write (or a bin-attack write primitive).
2. Overwrite `_IO_list_all` to point at a forged FILE on the heap.
3. In the forged FILE set `_mode <= 0` and `_IO_write_ptr > _IO_write_base` so the
   flush condition passes.
4. Set the forged `vtable` so `_IO_OVERFLOW` resolves to attacker code — pre-2.24,
   directly; post-2.24, combine with a vtable-range bypass
   ([file-vtable-hijack.md](file-vtable-hijack.md), House of Apple).
5. Trigger via normal `exit`/`abort` — House of Orange forces an `abort` through a
   corrupted top chunk on the next `malloc`.

!!! warning
    Since glibc 2.24 the naive "vtable = system" approach is blocked by
    `_IO_vtable_check`; modern FSOP pairs this with an in-range vtable
    (`_IO_str_jumps`/`_IO_wfile_jumps`).

## Detection

- Heap-resident FILE structs whose `vtable` is outside `__libc_IO_vtables`, or whose
  fields are inconsistent with a real stream.
- `_IO_list_all` head or `_chain` pointers that do not reference known stdio FILEs.
- Unsorted/large-bin `bk`/`fd` writes targeting the `_IO_list_all` address.

## Mitigation

- glibc 2.24+ vtable whitelist (`_IO_vtable_check`) blocks naive forged vtables.
- Heap-integrity hardening (tcache/unsorted-bin checks, safe-linking) reduces the
  write primitive that overwrites `_IO_list_all`.
- Full RELRO/ASLR and info-leak prevention.

## References

- [FSOP — CTF Wiki](https://ctf-wiki.mahaloz.re/pwn/linux/io_file/fsop/)
- [glibc genops.c (_IO_flush_all_lockp) — Bootlin](https://elixir.bootlin.com/glibc/glibc-2.35/source/libio/genops.c)
- [how2heap — house_of_orange.c](https://github.com/shellphish/how2heap/blob/master/glibc_2.23/house_of_orange.c)
