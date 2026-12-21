# /proc/modules and /sys/kernel/notes KASLR leak

> Recover the randomized load base of kernel modules from `/proc/modules` and parse the kernel's ELF `.notes` section from `/sys/kernel/notes` to defeat KASLR.

## Mechanism

!!! note
    Both files expose absolute kernel addresses that move with KASLR. `/proc/modules`
    prints each loaded module's text base (`mod->mem[MOD_TEXT].base`); since the module
    region is randomized per boot, one base derandomizes it. `/sys/kernel/notes` is the
    raw binary dump of the running `vmlinux`'s ELF `.notes` section (data emitted by the
    `ELFNOTE()` macro). It historically contained an absolute symbol address
    (`startup_xen`), so an unprivileged reader could parse the note and recover the KASLR
    offset — an exposure that existed since 2007, predating KASLR (2013).

## Walkthrough

`/proc/modules` line format, from `kernel/module/procfs.c` `m_show()`:

```c
seq_printf(m, "%s %u", mod->name, size);   /* name, total size      */
print_unload_info(m, mod);                  /* refcount + dependents */
seq_printf(m, " %s", /* state */ ... "Live");
value = m->private ? NULL : mod->mem[MOD_TEXT].base;
seq_printf(m, " 0x%px", value);             /* base address          */
```

So fields are: `name  size  refcount deps  state  0x<base>`. Read it with:

```console
$ cat /proc/modules
$ grep nf_tables /proc/modules
```

Address visibility is set in `modules_open()`:

```c
m->private = kallsyms_show_value(file->f_cred) ? NULL : (void *)8ul;
```

When the reader may **not** see values, `m->private` is non-NULL, so `value` becomes
`NULL` and the base prints as `0x0000000000000000`; a privileged reader gets the real
`mod->mem[MOD_TEXT].base`.

For `/sys/kernel/notes`, dump and parse the ELF notes blob (each note: name-size,
desc-size, type, then name and descriptor payload):

```console
$ hexdump -C /sys/kernel/notes | head
```

!!! warning
    `0x%px` is a **raw** pointer, gated only by the explicit `kallsyms_show_value()`
    check (the predicate `kptr_restrict` feeds) — not by `%pK` formatting. If that check
    passes for your context, the real base is printed verbatim.

## Detection

The kernel ships `scripts/leaking_addresses.pl`, extended to detect **binary-encoded**
addresses by comparing file contents against `/proc/kallsyms` — catching cases that
grep-based scanning missed (e.g. the binary `/sys/kernel/notes` leak).

## Mitigation

- `/sys/kernel/notes` was restricted to **root-only (0400)**, and a follow-up patch
  removed address relocations from the notes section entirely so no absolute address
  appears there.
- `/proc/modules` bases are zeroed for unprivileged users via `kallsyms_show_value()` /
  `kernel.kptr_restrict`.

## References

- [When ELF notes reveal too much (LWN.net)](https://lwn.net/Articles/962782/)
- [kernel/module/procfs.c at v6.6 (torvalds/linux)](https://raw.githubusercontent.com/torvalds/linux/v6.6/kernel/module/procfs.c)
- [Kernel protections (Ubuntu security documentation)](https://documentation.ubuntu.com/security/security-features/kernel-protections/)
