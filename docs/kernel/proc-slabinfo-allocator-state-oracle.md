# /proc/slabinfo allocator state oracle

> Read per-cache live/total object counts from `/proc/slabinfo` as a no-corruption oracle for heap grooming and spray success.

## Mechanism

!!! note
    `/proc/slabinfo` reports per-cache object accounting for the slab/SLUB allocator.
    Each allocation of a given object type moves a cache's `active_objs`/`num_objs`, and a
    new backing page bumps `num_slabs`. An attacker who can read this gets a precise,
    side-effect-free oracle: it confirms whether a spray filled a slab, whether it forced
    a new slab page (a fresh, contiguous region — useful for cross-cache and page-level
    grooming), and how many free slots remain — all without triggering any corruption.

## Walkthrough

Format (from `slabinfo(5)`):

```text
slabinfo - version: 2.1
# name   <active_objs> <num_objs> <objsize> <objperslab> <pagesperslab> \
  : tunables <limit> <batchcount> <sharedfactor> \
  : slabdata <active_slabs> <num_slabs> <sharedavail>
```

A real line quoted by the man page:

```text
sigqueue      100  100  160   25  1 : tunables  0  0  0 : slabdata   4   4  0
```

Field meaning: `active_objs` = objects currently in use; `num_objs` = total allocated
(in-use + free); `objsize` = bytes per object; `objperslab` = objects per slab;
`pagesperslab` = pages per slab; slabdata `active_slabs`/`num_slabs` = active/total slabs.
Under the default SLUB allocator the `tunables` read as `0` and are not writable.

Use it as a spray oracle by diffing before/after an allocation burst:

```console
# grep '^kmalloc-1024 ' /proc/slabinfo
kmalloc-1024  512  512  1024  32  8 : tunables 0 0 0 : slabdata 16 16 0
# ... spray N objects into kmalloc-1024 ...
# grep '^kmalloc-1024 ' /proc/slabinfo
kmalloc-1024  544  544  1024  32  8 : tunables 0 0 0 : slabdata 17 17 0
```

The jump in `active_objs` (512→544) and a new slab (`slabdata 16→17`) confirms the spray
landed and that a fresh slab page was carved.

!!! warning
    The file is **mode 0400 (root-only)** on stock kernels, so an unprivileged attacker
    normally cannot read it. It becomes an oracle when the attacker already holds elevated
    or container privilege, or on systems where its permissions have been relaxed.

## Mitigation

`/proc/slabinfo` is restricted so that "only root can read and (if the kernel was
configured with `CONFIG_SLAB`) write" it; the file mode is `0400`. Ubuntu lists it among
files made readable only by root. Keeping it root-only denies the oracle to unprivileged
exploits.

## References

- [slabinfo(5) — Linux manual page (man7.org)](https://man7.org/linux/man-pages/man5/slabinfo.5.html)
- [Kernel protections (Ubuntu security documentation)](https://documentation.ubuntu.com/security/security-features/kernel-protections/)
