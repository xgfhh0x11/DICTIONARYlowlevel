# House of Obstack

> Forge a FILE whose vtable points at glibc's legitimate `_IO_obstack_jumps`; the obstack flush path reaches `_obstack_newchunk`'s `CALL_CHUNKFUN` macro, which calls an attacker-controlled `chunkfun` function pointer — bypassing the `_IO_vtable_check` whitelist.

## Mechanism

!!! note "Invariant abused"
    Since glibc 2.24, `_IO_vtable_check` requires a FILE's vtable to lie inside the read-only `__libc_IO_vtables` section, which neutralizes arbitrary fake vtables. House of Obstack abuses the fact that `_IO_obstack_jumps` is itself a **legitimate, whitelisted** vtable inside that section. Pointing a forged FILE's vtable at it passes the check, yet its `_IO_obstack_xsputn` slot leads — via `obstack_grow` → `_obstack_newchunk` — to the `CALL_CHUNKFUN` macro:

    ```c
    #define CALL_CHUNKFUN(h, size) \
      (((h)->use_extra_arg) ? (*(h)->chunkfun)((h)->extra_arg, (size)) \
                            : (*(struct _obstack_chunk *(*)(long))(h)->chunkfun)((size)))
    ```

    `chunkfun`, `extra_arg`, and `use_extra_arg` all live inside the attacker-controlled `_IO_obstack_file` structure on the heap. So the whitelisted obstack vtable indirects through an **attacker-controlled function pointer with an attacker-controlled argument** — effectively `system("/bin/sh")` — without ever placing a vtable outside the read-only section.

## Walkthrough

Applies to **glibc 2.23–2.36** via the `_IO_obstack_xsputn`/`obstack_grow` path. On **2.37+** the equivalent flush path runs `__printf_buffer_as_file_overflow` → `__printf_buffer_flush` → `__printf_buffer_flush_obstack` → `__obstack_newchunk`, reaching the same `CALL_CHUNKFUN`.

1. **Get a FILE pointer under control.** Via heap corruption (e.g. an overlapping/UAF chunk reachable from `_IO_list_all`, or a directly controlled stream), arrange to control an `_IO_FILE`/`_IO_obstack_file` worth of bytes.

2. **Set the vtable to the obstack jumps table.** Write `&_IO_obstack_jumps` (plus the appropriate slot offset so `_IO_OVERFLOW`/`xsputn` dispatch reaches `_IO_obstack_xsputn`) into the FILE's vtable field. This passes `_IO_vtable_check` because it points inside `__libc_IO_vtables`.

3. **Forge the obstack fields.** The `_IO_obstack_file` embeds a `struct obstack`. Lay out the heap so that, relative to the structure base:
   - the `obstack` pointer field references your forged obstack;
   - `obstack->chunkfun` = `system` (or a gadget);
   - `obstack->extra_arg` = pointer to `"/bin/sh"`;
   - `obstack->use_extra_arg` set so the two-arg branch of `CALL_CHUNKFUN` is taken;
   - the size/`next_free`/`chunk_limit` fields are arranged so `obstack_grow` decides a new chunk is needed and calls `_obstack_newchunk`.

   ```text
   forged FILE:
     vtable          -> &_IO_obstack_jumps (+slot)
     obstack ptr     -> &fake_obstack (heap)
   fake_obstack:
     chunkfun        -> system
     extra_arg       -> "/bin/sh"
     use_extra_arg   -> 1
     (size fields)   -> force _obstack_newchunk
   ```

4. **Trigger the flush.** Reach `_IO_flush_all_lockp` (e.g. via `exit`, abort/`_IO_cleanup`, or a stdio call). The obstack `xsputn` runs, `obstack_grow` overflows the current obstack chunk, `_obstack_newchunk` fires `CALL_CHUNKFUN`, and `system("/bin/sh")` executes.

!!! warning "Footguns"
    - The slot offset matters: the dispatched virtual function must land on `_IO_obstack_xsputn`; an off-by-slot vtable pointer dispatches a different obstack routine.
    - The obstack size accounting must actually force a *new chunk*; if `obstack_grow` finds room, `_obstack_newchunk` is never called and `chunkfun` is never invoked.
    - Field offsets differ across glibc versions and between the pre-2.37 and 2.37+ paths — verify against the target's `struct obstack`/`_IO_obstack_file`.

## Detection

- A FILE whose vtable is `_IO_obstack_jumps` when the program does no legitimate obstack stream I/O.
- An obstack `chunkfun` pointing outside libc/the program's own chunk allocator.

## Mitigation

- Although `_IO_obstack_jumps` is whitelisted, hardened builds that drop obstack stream support or add per-vtable argument validation remove the gadget.
- General FSOP hardening (e.g. `_IO_cleanup`/`exit` not flushing attacker-reachable streams) reduces trigger surface.

## References

- [Glibc 堆利用之 house of 系列总结 — roderickchan](https://roderickchan.github.io/zh-cn/2023-02-27-house-of-all-about-glibc-heap-exploitation/)
- [angry-FSROP: Bypassing the vtable Check in glibc File Structures — kylebot](https://blog.kylebot.net/2022/10/22/angry-FSROP/)
- [reenabling_fsop_on_libc2_35 — Mymaqn](https://github.com/Mymaqn/reenabling_fsop_on_libc2_35)
- [FSOPAgain — un1c0rn-the-pwnie](https://github.com/un1c0rn-the-pwnie/FSOPAgain)
