# SLAB freelist randomization

> Shuffles the per-slab freelist so freshly allocated kernel objects no longer come back in sequential address order, weakening heap-layout determinism.

## Mechanism

!!! note
    Conceptual: WHY it works, the invariant/theory.

    The kernel SLAB/SLUB allocator carves a contiguous backing page (a "slab")
    into fixed-size object slots and threads a singly-linked **freelist**
    through the free slots. By default, when a new slab is created, the freelist
    is built in increasing index order: the first allocation returns slot 0, the
    next slot 1, and so on. This determinism is exactly what heap exploitation
    relies on — an attacker grooms the heap so that a victim object lands
    adjacent to (or is reclaimed into) an object they control, because they can
    predict *which* slot the next `kmalloc()` will hand out.

    `CONFIG_SLAB_FREELIST_RANDOM` breaks that invariant. At slab initialization
    the freelist order is permuted with a **Fisher-Yates shuffle**, so the order
    in which slots are handed out no longer matches their order in memory. The
    sequence is not regenerated per allocation (that would exhaust entropy and
    cost too much); instead a **precomputed random sequence** is generated once
    per cache size, and each freshly created slab page picks a random starting
    shift into that template. Each `kmem_cache` carries its own randomized
    list, seeded early at boot (using `RDRAND` where available to address
    early-boot entropy scarcity).

    The protection is probabilistic and **partial by design**. As the author
    notes, it "cannot mitigate heap overflows" — a linear overflow still
    corrupts whatever physically follows the source object. What it removes is
    *control*: the attacker can no longer reliably arrange that a specific
    high-value object is the physical neighbor, and overflow-to-use-after-free
    chaining becomes much less reliable.

## Walkthrough

Check whether the running kernel was built with the option:

```console
$ grep -E 'SLAB_FREELIST_(RANDOM|HARDENED)' /boot/config-$(uname -r)
CONFIG_SLAB_FREELIST_HARDENED=y
CONFIG_SLAB_FREELIST_RANDOM=y
```

If `/boot/config-*` is absent, the same symbols live under
`/proc/config.gz` when `CONFIG_IKCONFIG_PROC=y`:

```console
$ zcat /proc/config.gz | grep SLAB_FREELIST_RANDOM
CONFIG_SLAB_FREELIST_RANDOM=y
```

Conceptual demonstration of the effect — allocate several objects of the same
size back-to-back and inspect their addresses. Without randomization the
returned pointers are strictly sequential within a fresh slab:

```c
/* illustrative: kernel module fragment */
void *a = kmalloc(256, GFP_KERNEL);
void *b = kmalloc(256, GFP_KERNEL);
void *c = kmalloc(256, GFP_KERNEL);
pr_info("a=%px b=%px c=%px\n", a, b, c);
```

Expected behavior:

- **Without** `CONFIG_SLAB_FREELIST_RANDOM`: within one fresh slab, the three
  pointers ascend by exactly the object stride (`a`, `a+256`, `a+512`).
- **With** it: the three pointers fall within the same slab page but in a
  shuffled, non-sequential order — `b` may precede `a` in memory even though it
  was allocated later.

!!! warning
    This is a *grooming-hardening* feature, not a bounds check. It raises the
    cost and unreliability of heap feng-shui but does not stop a write past the
    end of an object. Pair it with `CONFIG_SLAB_FREELIST_HARDENED`
    (freelist-pointer obfuscation, see [slab-freelist-hardening](slab-freelist-hardening.md))
    and `init-on-free` for layered protection.

## Mitigation

Enable at build time:

```text
CONFIG_SLAB_FREELIST_RANDOM=y
```

Introduced in the v4.7–v4.8 era: the initial SLAB implementation landed in
Linux 4.7 and the SLUB extension followed in 4.8. The option is **disabled by
default**. Measured overhead is small (on the order of ~3% on SLUB in the
author's tests, with the worst case in size classes where new pages are
constantly created); it is generally considered cheap enough for production
hardening.

## References

- [mm: SLAB freelist randomization (LWN.net)](https://lwn.net/Articles/685047/)
- [CONFIG_SLAB_FREELIST_RANDOM — Linux Kernel Driver DataBase](https://cateee.net/lkddb/web-lkddb/SLAB_FREELIST_RANDOM.html)
- [Randomizing the Linux kernel heap freelists — Thomas Garnier](https://mxatone.medium.com/randomizing-the-linux-kernel-heap-freelists-b899bb99c767)
