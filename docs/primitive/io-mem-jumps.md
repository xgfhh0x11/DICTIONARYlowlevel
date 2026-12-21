# _IO_mem_jumps

> Forge an `open_memstream`/`fmemopen` FILE (`_IO_mem_jumps` vtable) so that `_IO_mem_finish` on close writes attacker-influenced values through its user buffer/size pointers.

## Mechanism

!!! note
    `open_memstream()` returns a `struct _IO_FILE_memstream` whose vtable is
    `_IO_mem_jumps`. It carries two user pointers, `bufloc` (`char**`) and `sizeloc`
    (`size_t*`), through which the library reports the growing buffer back to the caller.
    The abuse target is the `__finish` slot, `_IO_mem_finish`, reached on `fclose`: it
    `realloc`s the write buffer and then writes `*mp->bufloc = buffer` and
    `*mp->sizeloc = length` — i.e. it performs writes *through attacker-controllable
    pointer fields*. `_IO_mem_sync` similarly calls `_IO_str_overflow` to grow and then
    stores through the same fields. Forge those fields and closing the stream becomes a
    controlled write (and a controlled `realloc`/`free` of `_IO_write_base`).

## Walkthrough

Structure and finish (glibc `libio/memstream.c`):

```c
struct _IO_FILE_memstream {
  _IO_strfile _sf;
  char  **bufloc;
  size_t *sizeloc;
};

static int _IO_mem_finish (FILE *fp, int dummy) {
  struct _IO_FILE_memstream *mp = (struct _IO_FILE_memstream *) fp;
  char *buf = realloc (fp->_IO_write_base, fp->_IO_write_ptr - fp->_IO_write_base + 1);
  if (buf != NULL) {
    *mp->bufloc = buf;                                   /* write through bufloc  */
    *mp->sizeloc = fp->_IO_write_ptr - fp->_IO_write_base;/* write through sizeloc */
  }
  ...
}
```

Weaponization sketch:

1. Forge a memstream FILE with `vtable = &_IO_mem_jumps` (in range).
2. Set `bufloc`/`sizeloc` to target addresses; set `_IO_write_base/ptr` so the computed
   buffer pointer/length are the values you want written.
3. Trigger `fclose` → `_IO_mem_finish` writes the controlled values, and the `realloc`
   on `_IO_write_base` can be steered into a controlled free.

!!! warning
    This is a write/free primitive, not a direct call; chain it (e.g. write a fake
    `_IO_list_all` or another vtable target) for code execution.

## Detection

- Writes from `_IO_mem_finish`/`_IO_mem_sync` to non-stack/non-caller addresses.
- glibc check builds; heap-corruption detectors on the steered `realloc`/`free`.

## Mitigation

- glibc 2.24+ vtable range check; RELRO and hardened malloc to blunt the follow-on free.

## References

- [glibc libio/memstream.c (_IO_mem_jumps, _IO_mem_finish, _IO_mem_sync)](https://elixir.bootlin.com/glibc/latest/source/libio/memstream.c)
