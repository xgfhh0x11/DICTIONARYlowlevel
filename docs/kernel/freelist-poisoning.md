# Freelist poisoning

> Overwrite the SLUB freelist next-pointer to redirect allocations — and, conversely, the hardening (`CONFIG_SLAB_FREELIST_HARDENED`) and debug poison values designed to make exactly that overwrite detectable or useless.

## Mechanism

The term has two senses that meet at the same field. **Offensively**, "poisoning" the freelist means overwriting the next-pointer stored at `object + s->offset` inside a free chunk so the allocator returns an attacker-chosen address. **Defensively**, the kernel "poisons" freed memory: `CONFIG_SLAB_FREELIST_HARDENED` obfuscates the next-pointer, and the older `SLAB_POISON` debug feature fills object bodies with sentinel bytes so a use-after-free is visible.

!!! note
    The hardening invariant: the next-pointer is not stored in the clear. It is stored as `ptr XOR s->random XOR swab(ptr_addr)`, where `s->random` is a per-cache secret set at `kmem_cache_open()` and `ptr_addr` is the address the pointer is stored at. Decoding requires both, so a blind overwrite decodes to an unmapped address (and a stored `0` no longer decodes to `NULL`). The `swab(ptr_addr)` byte-swap was added after the original 2017 patch because `ptr` and `ptr_addr` are numerically close — without it the naive XOR leaked mostly-zero high bytes.

## Walkthrough

The encode/decode pair from `mm/slub.c`:

```c
/* encode on free */
encoded = (unsigned long)ptr ^ s->random ^ swab(ptr_addr);
/* decode on alloc */
decoded = (void *)(stored ^ s->random ^ swab(ptr_addr));
```

The original 2017 patch had **no** `swab()`:

```c
return (void *)((unsigned long)ptr ^ s->random ^ ptr_addr);
```

Debug poison constants from `include/linux/poison.h`:

```c
#define SLUB_RED_INACTIVE 0xbb   /* redzone, object free */
#define SLUB_RED_ACTIVE   0xcc   /* redzone, object in use */
#define POISON_INUSE      0x5a   /* in-use object body */
#define POISON_FREE       0x6b   /* freed object body ("kkkk") */
#define POISON_END        0xa5   /* last byte of freed body */
```

Practical reading: with `slub_debug=P`, a freed-then-read object shows `0x6b` bytes — a UAF-read tell. An exploit that needs to overwrite the next-pointer on a hardened kernel must first leak `s->random` and the chunk address; otherwise it commonly resorts to a low-byte partial overwrite that stays inside the same slab (no decode needed for in-slab targets), or avoids the pointer entirely by corrupting adjacent data fields (e.g. a neighbouring `msg_msg` size field).

## Detection

`SLAB_POISON` / redzones detect UAF (body reads back `0x6b`), uninitialized-use (`0x5a`), and OOB writes (redzone deviates from `0xbb`/`0xcc`). These are debug aids, not runtime barriers; production kernels usually leave them off.

## Mitigation

`CONFIG_SLAB_FREELIST_HARDENED` (obfuscation + `BUG_ON(object == fp)`) and `CONFIG_SLAB_FREELIST_RANDOM` (shuffled initial order) are the mainline mitigations. Known bypass classes: leak `s->random` and forge a valid encoding; partial low-byte in-slab overwrite; or switch to data-only corruption of neighbouring objects.

## References

- [linux/mm/slub.c (torvalds/linux)](https://raw.githubusercontent.com/torvalds/linux/master/mm/slub.c)
- [linux/include/linux/poison.h (torvalds/linux)](https://github.com/torvalds/linux/blob/master/include/linux/poison.h)
- [mm: Add SLUB free list pointer obfuscation (v4)](https://www.openwall.com/lists/kernel-hardening/2017/07/26/5)
