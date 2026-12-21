# tty_struct ops overwrite RIP control

> After a UAF or overflow places attacker data over a `tty_struct` in `kmalloc-1024`, overwrite its `ops` pointer to a fake `tty_operations` table; an `ioctl()` then dispatches through it, giving RIP control with the `tty_struct` as the argument.

## Mechanism

!!! note
    Once a UAF or slab overflow lets the attacker write over a `struct tty_struct` in
    **kmalloc-1024** (or a cross-cache variant landing in **kmalloc-cg-1k**), they overwrite the
    `ops` pointer at `+0x18` to point at a **fake** `tty_operations` table they control (sprayed
    on the heap, address derived from a leaked heap pointer). When userspace calls `ioctl()` on
    the ptmx fd, `tty_ioctl()` retrieves the tty via `file_tty(file)` and runs
    `if (tty->ops->ioctl) retval = tty->ops->ioctl(tty, cmd, arg);` — dispatching through the
    fake table, giving RIP control. The **magic `0x5401` must be preserved** at `+0x00` because
    `tty_paranoia_check()` runs before the dispatch; a corrupted magic returns `-EINVAL` and the
    hijack never fires. The third `ioctl` argument is attacker-controlled, and `tty` (and hence
    `rdi`) points at the `tty_struct`.

## Walkthrough

1. Reclaim/corrupt a `tty_struct` (same-cache via `/dev/ptmx` spray into `kmalloc-1024`, or
   cross-cache into `kmalloc-cg-1k`), preserving `magic == 0x5401`.
2. Point `ops` at a fake `tty_operations` table. The `ioctl` slot is at offset `12*8` (`+0x60`)
   in the table.
3. Trigger via `ioctl(ptmx_fd, cmd, arg)`. A stack-pivot gadget chains into a heap-resident ROP
   chain; one example from the PAWNYABLE walkthrough:

```text
push rdx ; xor eax, 0x415b004f ; pop rsp ; pop rbp ; ret   ; offset 0x14fbea (build-specific)
```

   pivoting `rsp` onto the ROP chain (after the gadget, `rbp` points back at the `tty_struct`).

!!! warning
    The teardown handlers (`close`, `shutdown`, `cleanup`) in the fake table must point to a
    `ret` gadget or a valid address, or the kernel panics when the fd is closed — exploits fill
    those slots with a `ret` gadget while only the targeted slot points at the pivot.

## Detection

`0x5401` magic integrity and unexpected non-`.rodata` `ops` pointers on tty objects are the
defensive signals; a control-flow violation under CFI is logged.

## Mitigation

- kCFI/CFI breaks the fake-vtable dispatch (call-target signature mismatch).
- Relocating function tables to `.rodata`, FG-KASLR, randomized/quarantined slab freelists, and
  segregating sensitive objects into dedicated caches all reduce reliability.

## References

- [PAWNYABLE UAF Walkthrough — Holstein v3 tty_struct RIP control (h0mbre)](https://h0mbre.github.io/PAWNYABLE_UAF_Walkthrough/)
- [kernelpwn/technique/tty_struct.md (smallkirby)](https://github.com/smallkirby/kernelpwn/blob/master/technique/tty_struct.md)
