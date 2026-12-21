# Fake object forgery

> Overwrite a freed object's embedded SLUB freelist next-pointer so the following allocation is handed out at an attacker-chosen address, where a fake kernel object has been forged.

## Mechanism

The SLUB allocator keeps free objects on a singly-linked per-CPU freelist. The link to the next free object is stored *inside the free object's own memory* at `(unsigned long)object + s->offset` (the `freeptr_addr`). On allocation, SLUB returns the freelist head and advances `head = get_freepointer(head)`; on free it writes the previous head into the new object via `set_freepointer()`.

!!! note
    The invariant being abused is that SLUB *trusts* the next-pointer it reads out of a free chunk. If an attacker can write to a freed object (UAF) or overflow into an adjacent free chunk and replace that next-pointer with an arbitrary value `T`, then after one intervening allocation the allocator returns `T`. The attacker pre-populates the memory at `T` with a forged object (a fake `struct file`, fake ops table, etc.), so the next "legitimate" allocation of that cache lands on attacker-shaped data — an arbitrary-allocation / fake-object primitive.

!!! warning
    On modern kernels the freelist pointer is XOR-obfuscated (`CONFIG_SLAB_FREELIST_HARDENED`), so forging a *valid* encoded next-pointer requires leaking the per-cache `s->random` secret and the storage address first; a blind overwrite decodes to an unmapped address and oopses.

## Walkthrough

The relevant accessors in `mm/slub.c`:

```c
/* simplified: pointer lives inside the free object body */
static inline void *get_freepointer(struct kmem_cache *s, void *object)
{
        unsigned long ptr_addr = (unsigned long)object + s->offset;
        return freelist_ptr_decode(s, *(freeptr_t *)ptr_addr, ptr_addr);
}

static inline void set_freepointer(struct kmem_cache *s, void *object, void *fp)
{
        unsigned long freeptr_addr = (unsigned long)object + s->offset;
        BUG_ON(object == fp);   /* under hardening: kills same-object double-free */
        *(freeptr_t *)freeptr_addr = freelist_ptr_encode(s, fp, freeptr_addr);
}
```

Conceptual exploitation flow (overflow or UAF into a free chunk):

1. Groom the target cache so a free chunk sits adjacent to a controllable object (see [slab grooming](slab-grooming.md)).
2. Trigger the bug to overwrite the free chunk's next-pointer with the address of attacker-controlled memory (e.g. a region populated via a [setxattr/userfaultfd heap spray](setxattr-userfaultfd-universal-heap-spray.md) or a known physmap location).
3. Allocate once to consume the corrupted chunk; the *next* allocation returns the forged address.
4. Allocate the victim object type at that address — the allocator now hands out the attacker's fake object, which can carry forged function pointers or privilege-relevant data fields.

??? example "Why offset 0 is not guaranteed"
    Older write-ups assume the next-pointer sits at object offset 0, but `s->offset` is allocator-chosen; on hardened kernels it is relocated toward the middle of the object so small linear overflows cannot reach it. Always read the real `s->offset` behaviour for the target kernel rather than assuming offset 0.

## Mitigation

`CONFIG_SLAB_FREELIST_HARDENED` obfuscates the next-pointer and adds `BUG_ON(object == fp)`; `CONFIG_SLAB_FREELIST_RANDOM` shuffles initial object order so adjacency is non-deterministic. Together these push attackers toward [cross-cache](cross-cache-attack.md) and data-only approaches rather than direct freelist forgery.

## References

- [SLUB Allocator Internals (kernel-internals.org)](https://kernel-internals.org/mm/slab-internals/)
- [mm: Add SLUB free list pointer obfuscation (kernel-hardening list)](https://www.openwall.com/lists/kernel-hardening/2017/07/06/1)
- [Reviving Exploits Against Cred Structs — Six Byte Cross Cache Overflow (Will's Root)](https://www.willsroot.io/2022/08/reviving-exploits-against-cred-struct.html)
