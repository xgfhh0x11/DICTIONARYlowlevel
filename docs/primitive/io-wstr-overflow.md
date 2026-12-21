# _IO_wstr_overflow

> Wide-string analogue of `_IO_str_overflow`: forge a wide string-stream (`_IO_wstr_jumps`) so the grow/finish path calls an attacker-controlled buffer function pointer.

## Mechanism

!!! note
    `_IO_wstr_overflow` grows a wide string-stream buffer; `_IO_wstr_finish` frees it
    (gated by the `_IO_FLAGS2_USER_WBUF` flag) and chains to `_IO_wdefault_finish`. Like the
    narrow string stream, the wide path historically reaches a function pointer stored in
    the strfile (`_s._allocate_buffer`/free-buffer field) and calls it with a size derived
    from the wide buffer bounds. Because `_IO_wstr_jumps` is in `__io_vtables`, a forged FILE
    pointing at it passes the glibc 2.24 range check; the invariant broken is identical to
    the narrow case — a range-valid vtable plus attacker-controlled buffer fields yields a
    controlled call/free in the wide-character code path.

## Walkthrough

Wide str slots and finish (glibc `libio/wstrops.c`):

```c
const struct _IO_jump_t _IO_wstr_jumps = {
  JUMP_INIT(finish,   _IO_wstr_finish),
  JUMP_INIT(overflow, (_IO_overflow_t) _IO_wstr_overflow),
  JUMP_INIT(underflow,(_IO_underflow_t) _IO_wstr_underflow),
  ...
};

void _IO_wstr_finish (FILE *fp, int dummy) {
  if (fp->_wide_data->_IO_buf_base && !(fp->_flags2 & _IO_FLAGS2_USER_WBUF))
    free (fp->_wide_data->_IO_buf_base);   /* controlled free if forged */
  _IO_wdefault_finish (fp, 0);
}
```

`_IO_wstr_overflow` allocates a new wide buffer (`malloc`/buffer-function), `wmemcpy`s the
old contents, and updates the wide write pointers. Forge recipe mirrors the narrow case:

1. `vtable = &_IO_wstr_jumps` (in range, see
   [io-vtable-check-bypass.md](io-vtable-check-bypass.md)).
2. Arrange wide buffer bounds / the strfile buffer-function field for a controlled call
   (or set `_wide_data->_IO_buf_base` and clear `_IO_FLAGS2_USER_WBUF` for a controlled
   `free`).
3. Trigger via `_IO_flush_all_lockp`
   ([fsop-via-io-list-all-io-flush-all-lockp.md](fsop-via-io-list-all-io-flush-all-lockp.md)).

!!! warning
    On modern glibc the buffer-function field is renamed/unused in static init, so the
    direct allocate-call form is blunted; the wide path is more reliably exploited through
    `_IO_wfile_jumps` / House of Apple 2 ([io-wfile-jumps.md](io-wfile-jumps.md)). Verify
    offsets against the target libc.

## Detection

- Calls/`free` from `_IO_wstr_overflow`/`_IO_wstr_finish` on objects never created as wide
  string streams.

## Mitigation

- glibc 2.24+ range check; later removal of indirect buffer calls; hardened malloc on the
  steered `free`; full RELRO.

## References

- [glibc libio/wstrops.c (_IO_wstr_jumps, _IO_wstr_overflow, _IO_wstr_finish)](https://elixir.bootlin.com/glibc/latest/source/libio/wstrops.c)
