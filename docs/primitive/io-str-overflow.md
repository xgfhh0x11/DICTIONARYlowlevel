# _IO_str_overflow

> Drive `_IO_str_overflow` on a forged string-stream FILE so its buffer-grow path calls an attacker-controlled function pointer with a controlled size argument (the House of Orange arbitrary call).

## Mechanism

!!! note
    `_IO_str_overflow` grows a string-stream (`_IO_str_jumps`) buffer when it fills. In the
    classic exploitable form it computes a new size `2 * old_blen + 100` and allocates the
    replacement buffer by **calling a function pointer stored in the strfile**
    (`_s._allocate_buffer`), passing the computed size. Because that allocate-buffer pointer
    and the FILE's buffer bounds live in attacker-controllable memory, House of Orange
    forges a string-stream so triggering overflow yields `allocate(size)` with attacker
    control of both — i.e. `system("/bin/sh")`-equivalent when `_allocate_buffer = system`
    and the buffer math makes the argument a pointer to `"/bin/sh"`. `_IO_str_finish` is the
    same idea on the free-buffer pointer.

## Walkthrough

The grow path (glibc `libio/strops.c`, classic form):

```c
int _IO_str_overflow (FILE *fp, int c) {
  ...
  if (... buffer must grow ...) {
    size_t new_size = 2 * (fp->_IO_buf_end - fp->_IO_buf_base) + 100;
    char *new_buf = (char *)(*((_IO_strfile *) fp)->_s._allocate_buffer)(new_size);
    /*                       ^^^ attacker-controlled call(size) ^^^                */
    ...
  }
}
```

House-of-Orange-style trigger:

1. Forge an `_IO_strfile` with `vtable = &_IO_str_jumps` (in range — passes the 2.24
   check, see [io-vtable-check-bypass.md](io-vtable-check-bypass.md)).
2. Arrange the buffer fields so the overflow path is taken and the computed `new_size`
   equals the address of `"/bin/sh"` (size = `(_IO_buf_end - _IO_buf_base)*2 + 100`).
3. Set `_s._allocate_buffer = system`.
4. Trigger `_IO_str_overflow` (e.g. via `_IO_flush_all_lockp` reached from `exit`/abort,
   see [fsop-via-io-list-all-io-flush-all-lockp.md](fsop-via-io-list-all-io-flush-all-lockp.md))
   → `system("/bin/sh")`.

!!! warning
    Hardened/newer glibc renamed the field (`_allocate_buffer_unused`) and no longer takes
    the indirect-call grow path in the static-init case, blunting the original House of
    Orange; the technique evolved into the str/wstr-jumps swap variant (see
    [io-str-overflow-io-str-jumps-abuse.md](io-str-overflow-io-str-jumps-abuse.md)) and the
    wide-path House of Apple 2 ([io-wfile-jumps.md](io-wfile-jumps.md)).

## Detection

- Indirect call from `_IO_str_overflow`/`_IO_str_finish` to a non-allocator address.
- glibc check builds; CFI over FILE virtual dispatch.

## Mitigation

- glibc 2.24+ vtable range check; later removal of the indirect allocate-buffer call;
  full RELRO and pointer guard limit follow-on targets.

## References

- [glibc libio/strops.c (_IO_str_overflow, _IO_str_finish, _IO_str_jumps)](https://elixir.bootlin.com/glibc/latest/source/libio/strops.c)
