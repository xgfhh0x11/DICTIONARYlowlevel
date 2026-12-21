# _IO_2_1_stdout_ leak

> Corrupt the stdout FILE struct so the next puts/printf flushes adjacent libc memory, leaking a libc pointer to defeat ASLR.

## Mechanism

!!! note
    glibc's buffered write path (`_IO_new_file_overflow` → `_IO_do_write` →
    `new_do_write`) flushes `count = _IO_write_ptr - _IO_write_base` bytes.
    For an idle stdout these pointers are equal, so `count == 0` and nothing
    leaks. The attack breaks that invariant by editing the
    `_IO_2_1_stdout_` FILE struct:

    - Set `_flags = 0xfbad1800` = `0xfbad0000` (magic)
      `| _IO_CURRENTLY_PUTTING (0x800) | _IO_IS_APPENDING (0x1000)`. These
      steer execution past the checks straight into the write, asserting
      "there is buffered output."
    - Overwrite the **low byte(s) of `_IO_write_base` to `0x00`** (a single
      relative null-byte write). Now `_IO_write_base < _IO_write_ptr`, so
      `count` becomes large and `write()` dumps memory from the lowered base
      forward — across adjacent libc structures full of pointers.
    - `_IO_read_end` is zeroed too so the `new_do_write` offset/`lseek`
      validation (skipped when `_IO_IS_APPENDING` is set) does not abort.

The invariant: the FILE struct *is* the flush descriptor. Lowering its write
base turns a normal print into an out-of-bounds memory dump.

!!! warning
    Offsets are **libc-build-specific**. The `_flags`/`_IO_write_base` trick is
    demonstrated on glibc **2.23, 2.27, 2.31**; the numeric leak offset (e.g.
    `leak - 0x3ed8b0`) must be recomputed per libc. Modern glibc (≥ 2.35)
    tightens FILE handling and vtable checks, so classic FSOP mechanics differ.

## Walkthrough

Overwrite `_IO_2_1_stdout_` starting at `_flags`, then read the leak:

```python
from pwn import *
payload  = p64(0xfbad1800)        # _flags: magic | CURRENTLY_PUTTING | IS_APPENDING
payload += p64(0)*3               # _IO_read_ptr / _IO_read_end / _IO_read_base
payload += b"\x00"                # low byte of _IO_write_base -> 0x00

# ... deliver via your write primitive onto &_IO_2_1_stdout_ ...
# next buffered output triggers the leak:
leak = u64(p.recv(6).ljust(8, b"\x00"))
libc.address = leak - 0x3ed8b0    # glibc-2.27 specific offset
log.info("libc base: %#x", libc.address)
```

Expected output: instead of printing normally, the program emits a run of raw
bytes containing libc pointers; subtracting the known symbol offset yields the
libc base, after which a [ret2libc](ret2libc.md) or hook overwrite is trivial.

## Mitigation

- glibc ≥ 2.35 hardens `_IO_FILE` vtable/handle checks, breaking the naive
  variant; modern FSOP must satisfy `_IO_vtable_check`.
- The leak needs a [relative write](relative-read-write.md) or partial
  overwrite reaching `&_IO_2_1_stdout_`; PIE/ASLR raise the bar but this is
  itself an ASLR-defeating leak.

## References

- [File Stream Oriented Programming: SECCON CTF 2020 (faraz.faith)](https://faraz.faith/2020-10-13-FSOP-lazynote/)
- [Using IO_FILE to leak libc (Angelboy technique, HackMD)](https://hackmd.io/@y198/HkR3Bz1-s)
