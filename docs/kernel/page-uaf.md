# Page UAF

> A use-after-free where the dangling reference points at a freed *page* rather than a freed slab object — so the reclaiming allocation can be any page-backed object, making the bug type-independent and immune to per-cache hardening.

## Mechanism

!!! note
    An object-level UAF dangles a pointer into a freed slab object; the page UAF dangles a
    reference to a freed **page**. The invariant that makes this powerful: when a whole slab is
    freed (or a *bridge object* holding a `page *` is corrupted), the backing page leaves the
    `kmem_cache` and returns to the **buddy allocator**, where it is no longer typed. Whatever
    subsystem next requests that page — slab refill for a different cache, a pipe buffer, a page
    table — reuses it. The dangling page reference therefore overlaps an object of the
    attacker's choosing, regardless of the original bug's cache. This sidesteps freelist
    randomization, RCU grace periods, and cache isolation that block object-level reuse.

A "bridge object" is a slab object that itself owns a page pointer. The Phrack writeup names
`struct pipe_buffer` (which has a `page` field, in `kmalloc-192`) as a canonical example:
corrupt its `page` pointer to alias an adjacent page, free that page through one bridge while a
second bridge keeps the dangling reference, and the page is now UAF.

## Walkthrough

```c
/* Conceptual page-UAF via a pipe_buffer bridge object (Phrack 71). */

/* 1. Allocate two pipes; each pipe_buffer carries a `page *`. */
int a[2], b[2]; pipe(a); pipe(b);

/* 2. Use the bug to corrupt pipe_buffer.page in one buffer so two
      pipe_buffers reference the SAME physical page. */

/* 3. close() one pipe -> its pipe_buffer is released and the shared
      page is returned to the buddy allocator ("the entire page to be
      freed ... returned to the buddy allocator for future slab
      allocations"). The other pipe still holds a dangling reference. */
close(a[0]); close(a[1]);

/* 4. Reclaim: spray a victim object that lands on the freed page.
      Read/write it through the surviving (dangling) pipe. */
```

Once the page is dangling, the reclaim target is wide open:

```c
/* exhaust existing slab caches so the next same-size allocation must
   carve a fresh page off the buddy allocator -> it grabs the freed page */
spray_until_slab_empty();
spray_victim_objects();        /* e.g. struct cred: set cred.uid = 0 */
read_back_via_dangling_pipe(); /* leak/overwrite overlapped victim */
```

??? example "Post-v5.14 wrinkle"
    The writeup notes `pipe_buffer` was isolated into a dedicated `kmalloc-cg` cache after
    Linux v5.14, so the bridge object and victim no longer share a cache by default. That forces
    a [cross-cache step](cross-cache-attack.md): free the bridge's slab fully so its page hits
    the buddy allocator, then reclaim with the victim type from a different cache.

!!! warning
    The reclaim is order- and pressure-sensitive: the freed page only re-serves the victim if
    the spray drives an allocation of the same order, migrate type, and PCP/NUMA state as the
    slab page. Exhaust the relevant cache *before* spraying, or the page never returns to your
    target allocation.

## Detection

A freed page being read/written through a stale reference produces inconsistent page state;
KASAN flags the original page free/use mismatch. At runtime, slab-cache exhaustion bursts
immediately followed by allocations of an unrelated page-backed type are a behavioral signal.

## Mitigation

- Page/slab isolation (`SLAB_VIRTUAL`, dedicated virtual ranges) keeps a freed slab page from
  being remapped as a foreign-type page, breaking the cross-type reclaim.
- Hardened `pipe_buffer` / bridge-object placement and freelist hardening raise the cost of
  corrupting the `page *` in the first place.

See also [page spray](page-spray.md), [PageJack page-level UAF](pagejack-page-level-uaf.md),
[udmabuf driver page UAF](udmabuf-driver-page-uaf.md).

## References

- [A novel page-UAF exploit strategy (Phrack 71:13)](https://phrack.org/issues/71/13)
- [Take a Step Further: Understanding Page Spray in Linux Kernel Exploitation (USENIX Security 2024)](https://www.usenix.org/system/files/usenixsecurity24-guo-ziyi.pdf)
