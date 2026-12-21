# tty_operations hijack

> Leak (or overwrite) the `const struct tty_operations *ops` pointer inside a `struct tty_struct` obtained from `/dev/ptmx`: reading it reveals `ptm_unix98_ops` and defeats KASLR; repointing it redirects a function-table dispatch.

## Mechanism

!!! note
    Opening `/dev/ptmx` calls `ptmx_open()`, which calls `tty_alloc_file()` (a
    `tty_file_private` in **kmalloc-32**) and `tty_init_dev()` (a `struct tty_struct` of roughly
    `0x2B8` bytes in **kmalloc-1024**). The first 4 bytes are `magic = TTY_MAGIC (0x5401)`,
    which lets an attacker positively identify a leaked/reclaimed tty by checking the first
    dword. At offset `+0x18` sits `ops` (`const struct tty_operations *`), pointing at
    `ptm_unix98_ops` (master side from ptmx) or `pty_unix98_ops`. Because that target is at a
    fixed offset from the kernel base, leaking `ops` and subtracting the known offset yields the
    KASLR base. The `tty_operations` table is a vtable of device actions (`open`, `close`,
    `ioctl`, `write`, …), so any entry also leaks a `.text` address. `tty_ioctl()` runs
    `tty_paranoia_check()` first, which validates the magic and returns `-EINVAL` if wrong — so
    the magic must be preserved across any corruption.

## Walkthrough

Confirmed `tty_struct` layout:

- `+0x00` `magic` (4 bytes) = `0x5401`; `+0x04` `kref`
- `+0x08` `dev` (`struct device *`)
- `+0x10` `driver` (`struct tty_driver *`, must be a valid address)
- `+0x18` `ops` (`struct tty_operations *`) — the leak/overwrite target
- `+0x20` `index`

```c
/* validate a reclaimed/leaked object and recover the kernel base */
if (*(int32_t *)magic_buf != 0x5401)
    return false;                  /* not a tty_struct */
unsigned long ops = leaked_ops;    /* read from offset +0x18 */
unsigned long kbase = ops - 0xc39b40;   /* offset is build-specific */
```

The leaked `ops` value's low bits identify the symbol; subtracting the static
`ptm_unix98_ops` offset for the target kernel gives the randomized base.

!!! warning
    The `tty_operations` table itself lives in read-only memory (`const` / `.rodata`), so the
    table cannot be written; the leak abuses the *readable pointer*. Control-flow abuse instead
    repoints `ops` to attacker-controlled memory (see
    `tty-struct-ops-overwrite-rip-control`).

## Detection

The deterministic `0x5401` magic is a strong heap-integrity oracle for defenders monitoring
slab corruption or UAF reuse of `kmalloc-1024`.

## Mitigation

- CFI (`CONFIG_CFI_CLANG` / kCFI) validates the indirect-call target type, blocking
  fake-`ops` dispatch.
- `CONFIG_SLAB_FREELIST_RANDOM`, dedicated-cache separation, and FG-KASLR reduce the
  reliability of leak-and-reclaim against the tty cache.

## References

- [kernelpwn/technique/tty_struct.md (smallkirby)](https://github.com/smallkirby/kernelpwn/blob/master/technique/tty_struct.md)
- [PAWNYABLE UAF Walkthrough — Holstein v3 (h0mbre)](https://h0mbre.github.io/PAWNYABLE_UAF_Walkthrough/)
