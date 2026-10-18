# SLAB freelist hardening

> Obfuscates SLUB free-list pointers with a per-cache random XOR keyed on the pointer's own storage address, breaking the classic freelist-overwrite heap primitive.

## Mechanism

!!! note
    `CONFIG_SLAB_FREELIST_HARDENED` hardens the SLUB allocator's internal
    free-list metadata. The invariant: **the next-object pointer embedded
    in a freed slab object is never stored in plaintext, and the
    obfuscation key is bound to where the pointer lives**, so an attacker
    who can overwrite that word cannot place a chosen plaintext address
    there.

    SLUB stores its singly-linked free list *inside* freed objects: the
    first word of a free object holds the address of the next free object.
    A classic heap exploit overwrites that word (via overflow or
    use-after-free) so the next allocation returns an attacker-chosen
    address — an arbitrary-write or fake-object primitive.

    The hardening transforms the stored value with two secrets:

    - `s->random` — a per-`kmem_cache` random value (`get_random_long()`),
      unknown to the attacker.
    - `ptr_addr` — the **address of the slot** that holds the pointer.

    The encoding is a triple XOR:

    ```c
    static inline void *freelist_ptr(const struct kmem_cache *s, void *ptr,
                     unsigned long ptr_addr)
    {
    #ifdef CONFIG_SLAB_FREELIST_HARDENED
        return (void *)((unsigned long)ptr ^ s->random ^ ptr_addr);
    #else
        return ptr;
    #endif
    }
    ```

    Including `ptr_addr` is the subtle part. With only `ptr ^ random`, the
    same key obfuscates every pointer in a cache, so a single leak of one
    {plaintext, obfuscated} pair recovers `random` and lets the attacker
    forge any pointer. Mixing in the storage address makes the effective
    key position-dependent: the value written to slot A cannot be replayed
    at slot B, and a forged target requires knowing both `s->random` and
    the exact address where the pointer will be stored.

## Walkthrough

The defense lives in `mm/slub.c`. The per-cache key is added to the
allocator descriptor:

```c
struct kmem_cache {
    /* ... */
    unsigned long random;   /* only with CONFIG_SLAB_FREELIST_HARDENED */
};

/* at cache creation */
s->random = get_random_long();
```

Every freelist traversal/store passes the slot address so the XOR is
symmetric (encode == decode):

```c
/* get the decoded next pointer */
next = freelist_ptr(s, *(void **)ptr_addr, (unsigned long)ptr_addr);

/* store the encoded next pointer */
*(void **)ptr_addr = freelist_ptr(s, next_obj, (unsigned long)ptr_addr);
```

Confirm it is enabled on a running kernel:

```bash
zcat /proc/config.gz | grep SLAB_FREELIST_HARDENED
# CONFIG_SLAB_FREELIST_HARDENED=y
```

!!! warning
    Without `ptr_addr` in the XOR, a single info leak of one obfuscated
    pointer plus its known plaintext target trivially yields `s->random`
    (`random = obf ^ ptr`), defeating the whole scheme. The storage-address
    term is what forces the attacker to additionally know *where* the
    forged pointer will be written.

The patch reported negligible overhead — on the order of ~0.07% in the
author's benchmarking.

## Detection

From an exploitation standpoint, a freed SLUB object's first word will be
a high-entropy value rather than a recognizable kernel pointer when the
hardening is active. Defensively, the presence of `random` in
`struct kmem_cache` and `=y` for the config option in `/proc/config.gz`
indicate the mitigation is compiled in.

## Mitigation

Bypasses and limitations:

- **Requires leaks.** An attacker who can leak both `s->random` and the
  target slot address can compute a valid obfuscated value and resume the
  freelist-overwrite primitive; the hardening raises the bar to needing
  runtime info, it does not make the primitive impossible.
- **Only protects the freelist pointer.** Other in-object or adjacent slab
  metadata, and non-freelist heap-grooming techniques, are untouched. It
  pairs with [slab-freelist-randomization](slab-freelist-randomization.md)
  (randomizes free-list *order*) and broader
  [slab-freelist-hardening](slab-freelist-hardening.md)-adjacent measures
  like [init-on-free](init-on-free.md) and
  [hardened-usercopy](hardened-usercopy.md).
- **Complementary, not standalone.** Combine with
  [slab-freelist-randomization](slab-freelist-randomization.md) and
  [init-on-alloc](init-on-alloc.md) for defense in depth.

## References

- [\[PATCH v4\] mm: Add SLUB free list pointer obfuscation (kernel-hardening)](https://www.openwall.com/lists/kernel-hardening/2017/07/26/5)
- [CONFIG_SLAB_FREELIST_HARDENED — Linux Kernel Driver DataBase](https://cateee.net/lkddb/web-lkddb/SLAB_FREELIST_HARDENED.html)
