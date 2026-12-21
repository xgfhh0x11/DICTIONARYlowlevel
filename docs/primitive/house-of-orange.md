# House of Orange

> Free the top chunk with no `free()` by abusing `sysmalloc`, then chain an unsorted-bin attack on `_IO_list_all` into File-Stream-Oriented-Programming (FSOP) for arbitrary code execution on pre-2.24 glibc.

## Mechanism

!!! note "Invariant abused"
    The classic House of Orange exploits the fact that `sysmalloc` will **free the old top chunk** when it has to extend the heap and the new top is not contiguous with the old one. The top chunk is normally never freed and therefore is never validated like an ordinary chunk: its size is attacker-controlled via overflow. By shrinking the top's size to a small, page-aligned value with `PREV_INUSE` set, an oversized request forces `sysmalloc` to satisfy the check `(old_top_size >= MINSIZE) && prev_inuse(old_top)` and dump the old top into the **unsorted bin** — giving a freed, attacker-sized chunk without ever calling `free()`.

    From there the unsorted bin's partial-unlink (`bck->fd = unsorted_chunks(av)`) performs a single write of a libc address into `bk->fd`. Pointing `bk` at `_IO_list_all - 0x10` overwrites the head of the global FILE list. Finally, on pre-2.26 glibc, `malloc_printerr` → `__libc_message` → `_IO_flush_all_lockp` walks `_IO_list_all` and calls each FILE's `_IO_OVERFLOW`, i.e. an attacker-chosen vtable entry. There is **no vtable whitelist** before 2.24, so the forged FILE's vtable can point at a fake table whose `__overflow` slot is `system`.

## Walkthrough

Applies to **glibc ≤ 2.23**. Requires a single heap overflow into the top chunk.

1. **Shrink the top chunk.** Allocate a chunk adjacent to the top, then overflow to overwrite the top chunk size with a small page-aligned value (e.g. `0xc01`, keeping `PREV_INUSE`). The remainder of the page must align so that `old_top + old_size` lands on a page boundary, satisfying `sysmalloc`'s assertion.

   ```c
   // overflow target: the top chunk size field
   *(size_t*)(top_size_addr) = 0xc01; // page-aligned + PREV_INUSE
   ```

2. **Force `sysmalloc` to free the old top.** Request a chunk larger than the (now tiny) top:

   ```c
   malloc(0x1000); // top can't serve it -> sysmalloc() -> old top freed into unsorted bin
   ```

   The freed old-top is now an unsorted-bin chunk whose size you controlled.

3. **Forge the freed chunk for the unsorted-bin attack + fake FILE.** Reuse the overflow to write a fake `_IO_FILE` into the body of the freed top and set its `bk = &_IO_list_all - 0x10`. Craft the FILE so that:
   - `fp->_mode <= 0` and `fp->_IO_write_ptr > fp->_IO_write_base` so `_IO_OVERFLOW` is reached during the flush;
   - the chunk `size` field doubles as a fake FILE field that routes the smallbin index to the FILE pointer;
   - `vtable` points to a fake table whose `__overflow` slot is `system`, with `/bin/sh` at the start of the struct.

4. **Trigger.** Request another allocation. malloc sorts the corrupted unsorted chunk, the unsorted-bin attack writes `unsorted_chunks(av)` into `_IO_list_all`, and the bad metadata trips `malloc_printerr`:

   ```c
   malloc(0x10); // unsorted-bin attack fires -> abort -> _IO_flush_all_lockp -> system("/bin/sh")
   ```

!!! warning "Footguns"
    - The top size must be **page-aligned** AND keep `PREV_INUSE`, or the `sysmalloc` assertion fails before the free.
    - The fake FILE overlaps the unsorted chunk header; the `size` field is reused both as a chunk size (to land in a smallbin) and as a FILE field, so the value must satisfy both roles.
    - This is fundamentally a pre-2.24 technique; later it needs to be combined with a separate vtable bypass (e.g. `_IO_str_jumps`, House of Apple).

## Detection

- Top chunk size that is page-aligned and far smaller than the arena's mapped size.
- A FILE on the heap with a vtable pointer outside the `__libc_IO_vtables` section.
- `_IO_list_all` pointing into the heap rather than `_IO_2_1_stderr_`.

## Mitigation

- **glibc 2.24**: `_IO_vtable_check` added — vtable must lie inside the read-only `__libc_IO_vtables` range, breaking the direct fake-vtable step.
- **glibc 2.26** (commit `91e7cf982d`): `malloc_printerr` no longer calls `_IO_flush_all_lockp`, removing the abort→FSOP path.
- **glibc 2.29+**: unsorted-bin integrity check (`bk->fd == victim`) hardens the unsorted-bin-attack write.

## References

- [shellphish/how2heap — house_of_orange.c (glibc 2.23)](https://github.com/shellphish/how2heap/blob/master/glibc_2.23/house_of_orange.c)
- [House of Orange — Nightmare (guyinatuxedo)](https://guyinatuxedo.github.io/43-house_of_orange/house_orange_exp/)
- [House of Orange — HackTricks](https://book.hacktricks.xyz/binary-exploitation/libc-heap/house-of-orange)
- [Overview of GLIBC heap exploitation techniques — 0x434b](https://0x434b.dev/overview-of-glibc-heap-exploitation-techniques/)
