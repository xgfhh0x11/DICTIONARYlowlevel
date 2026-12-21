# _IO_file_jumps

> The default vtable for disk-backed glibc streams; forging a FILE that uses it routes `__overflow`/`__underflow` (`_IO_new_file_overflow`/`_underflow`) through attacker-controlled buffer pointers.

## Mechanism

!!! note
    `_IO_file_jumps` is the standard vtable installed on `FILE*` streams backed by a file
    descriptor (`fopen`, `stdin`/`stdout`/`stderr`). The reachable slots are
    `__overflow → _IO_new_file_overflow` (called when the write buffer is full or on
    flush) and `__underflow → _IO_new_file_underflow` (called to refill the read buffer).
    These functions act purely on the FILE's own buffer pointers (`_IO_write_base/ptr/end`,
    `_IO_read_ptr/end`, `_IO_buf_base/end`) and `_fileno`. The invariant FSOP breaks: those
    pointers and the `_flags`/`_fileno` are attacker-writable libc data, so a forged or
    corrupted FILE turns a benign flush (e.g. during `exit` → `_IO_flush_all`) into a
    controlled `write(2)`/`read(2)` of attacker-chosen memory ranges, or an arbitrary call
    when combined with a vtable swap (see [io-vtable-check-bypass.md](io-vtable-check-bypass.md)).

## Walkthrough

`_IO_file_jumps` is the base table that FSOP chains start from. Key slots (glibc
`libio/fileops.c`):

```c
const struct _IO_jump_t _IO_file_jumps = {
  JUMP_INIT(finish,    _IO_file_finish),
  JUMP_INIT(overflow,  _IO_file_overflow),   /* _IO_new_file_overflow */
  JUMP_INIT(underflow, _IO_file_underflow),  /* _IO_new_file_underflow */
  JUMP_INIT(xsputn,    _IO_file_xsputn),
  JUMP_INIT(seekoff,   _IO_new_file_seekoff),
  ...
};
```

A controlled-write via `_IO_2_1_stdout_` (no vtable swap needed, defeats nothing — pure
field abuse):

1. Set `_flags = 0xfbad1800` (magic | `_IO_IS_APPENDING`), clear `_IO_NO_WRITES`.
2. Point `_IO_write_base` at the libc/secret you want to leak and `_IO_write_ptr/end`
   past it; set `_fileno = 1`.
3. The next buffered print flushes through `_IO_new_file_overflow` →
   `_IO_do_write` → `write(1, _IO_write_base, len)` — leaking that range to stdout.

!!! warning
    Pure-field abuse of `_IO_file_jumps` slots is *not* gated by the vtable check (the
    vtable is the real one). It gives controlled read/write, not directly arbitrary call;
    for code execution you swap to `_IO_str_jumps`/`_IO_wfile_jumps` while staying in range.

## Detection

- Unexpected large `write`/`read` syscalls originating from `_IO_do_write`/`_IO_file_xsputn`.
- Hardened FILE structures (`_IO_USE_OLD_IO_FILE`, glibc check builds) tripping on
  inconsistent buffer pointers.

## Mitigation

- glibc 2.24+ vtable range check ([io-vtable-check-bypass.md](io-vtable-check-bypass.md))
  stops arbitrary-vtable variants; full RELRO and pointer guard limit follow-on calls.

## References

- [glibc libio/fileops.c (_IO_file_jumps, _IO_new_file_overflow/underflow)](https://elixir.bootlin.com/glibc/latest/source/libio/fileops.c)
