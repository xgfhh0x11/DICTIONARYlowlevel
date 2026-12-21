# _IO_str_overflow / _IO_str_jumps abuse

> Swap a forged FILE's vtable to the legitimate, in-range `_IO_str_jumps` so that the slot reached by a flush (`__overflow` → `_IO_str_overflow`, or `__finish` → `_IO_str_finish`) performs an attacker-controlled call.

## Mechanism

!!! note
    This is the vtable-swap framing of the string-stream primitive. Rather than forging a
    full `fmemopen`/`open_memstream` object, the attacker takes any controllable FILE,
    points its `vtable` at `_IO_str_jumps` (which lives inside `__io_vtables`, so it passes
    the glibc 2.24 range check), and arranges the buffer fields so the function triggered by
    the FSOP flush is `_IO_str_overflow` or `_IO_str_finish`. Both dereference the strfile's
    allocate/free buffer pointer (`_s._allocate_buffer`) and call it with a size computed
    from the buffer bounds — converting a *range-valid* vtable into an arbitrary call. The
    invariant: the range check validates the vtable's location, not which table is
    semantically correct for the object, so a normal FILE can "become" a string stream.

## Walkthrough

`_IO_str_jumps` slots (glibc `libio/strops.c`):

```c
const struct _IO_jump_t _IO_str_jumps = {
  JUMP_INIT(finish,   _IO_str_finish),
  JUMP_INIT(overflow, _IO_str_overflow),
  JUMP_INIT(underflow,_IO_str_underflow),
  JUMP_INIT(xsputn,   _IO_default_xsputn),
  JUMP_INIT(seekoff,  _IO_str_seekoff),
  ...
};
```

`_IO_str_finish` free path (alternative trigger):

```c
void _IO_str_finish (FILE *fp, int dummy) {
  if (fp->_IO_buf_base && !(fp->_flags & _IO_USER_BUF))
    (((_IO_strfile *) fp)->_s._free_buffer_unused) (fp->_IO_buf_base);  /* call(ptr) */
  ...
}
```

Swap recipe:

1. Corrupt a reachable FILE so `vtable = &_IO_str_jumps` (in range).
2. To use `_IO_str_overflow`: set buffer bounds so `new_size == &"/bin/sh"`,
   `_s._allocate_buffer = system`, and ensure the grow branch is taken.
   To use `_IO_str_finish`: clear `_IO_USER_BUF`, set `_IO_buf_base = &"/bin/sh"`,
   `_s._free_buffer = system`.
3. Trigger the flush via `_IO_flush_all_lockp`
   ([fsop-via-io-list-all-io-flush-all-lockp.md](fsop-via-io-list-all-io-flush-all-lockp.md)).

!!! warning
    The exact field offsets and which branch is taken differ across glibc versions; modern
    libc renamed the buffer-function fields and removed some indirect calls, pushing this
    toward the wide-path House of Apple 2 ([io-wfile-jumps.md](io-wfile-jumps.md)).

## Detection

- Indirect calls from `_IO_str_overflow`/`_IO_str_finish` to non-allocator addresses.
- A FILE whose vtable is `_IO_str_jumps` but which was never a string stream.

## Mitigation

- glibc 2.24+ range check (bypassed here by reuse), later removal of indirect buffer
  calls, full RELRO, pointer guard.

## References

- [glibc libio/strops.c (_IO_str_jumps, _IO_str_overflow, _IO_str_finish)](https://elixir.bootlin.com/glibc/latest/source/libio/strops.c)
- [angry-FSROP: Bypassing vtable Check in glibc — kylebot](https://blog.kylebot.net/2022/10/22/angry-FSROP/)
