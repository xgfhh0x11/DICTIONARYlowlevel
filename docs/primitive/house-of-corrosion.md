# House of Corrosion

> Leakless write-after-free to shell via an unsorted-bin attack on `global_max_fast`, turning fastbin frees into controlled writes.

## Mechanism

House of Corrosion turns a write-after-free into shell execution **without leaking any
addresses** in a PIE target. It directs an unsorted-bin attack against `global_max_fast`:
overwriting a freed unsorted chunk's `bk` so the writeback stores the unsorted-bin address
into `global_max_fast`. Once `global_max_fast` is huge, *large* chunks now qualify for
fastbin insertion on free, turning fastbin free/alloc into controlled writes into the libc
data region.

!!! note
    Targets glibc ~2.23–2.27 (Ubuntu 18.04's 2.27), with an addendum adapting to 2.29.
    These writes corrupt the `stderr` `_IO_FILE` to drive `_IO_str_overflow` to a
    one-gadget — a "House of Orange updated" for that era.

## Walkthrough

1. **Unsorted-bin attack on `global_max_fast`:** overwrite the two least-significant bytes
   of a victim unsorted chunk's `bk` to point near `global_max_fast` — requiring a guess of
   ~4 bits of ASLR entropy (≈1-in-16). After the next allocation, `global_max_fast` holds a
   huge value.
2. **Fastbin writes as primitives:** with `global_max_fast` enlarged, freeing
   controlled-size chunks inserts them into fastbins indexed by size, so a free writes a
   value into libc at a chosen offset. The README defines `chunk size = (delta * 2) + 0x20`
   to target a given offset `delta`.
3. **Corrupt `stderr` and fire:** set `stderr`'s `_flags`, `_IO_write_ptr`, `_IO_buf_base`,
   `_IO_buf_end`, and vtable so triggering stderr stream activity reaches `_IO_str_overflow()`,
   landing on a one-gadget for a shell.

!!! warning
    Offsets and the `chunk size` formula are tied to the specific libc; the ~4-bit guess
    means the exploit is probabilistic.

## Mitigation

Designed around the mitigations introduced between 2.23 and 2.27. glibc later hardened the
unsorted bin (the `bck->fd == victim` check) and 2.29 added integrity checks plus removal of
some exploitable function pointers, requiring extra bypasses. Detection: `global_max_fast`
holding an implausibly large value, or fastbins containing oversized chunks.

## References

- [House-of-Corrosion README — CptGibbon/House-of-Corrosion](https://github.com/CptGibbon/House-of-Corrosion/blob/master/README.md)
