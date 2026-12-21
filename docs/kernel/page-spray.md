# Page spray

> A page-granular reclaim technique: after a freed kernel slab page (or page-level UAF) returns to the page allocator, spray many page allocations whose contents you control to land on top of the freed page and overwrite the victim.

## Mechanism

!!! note
    Object-level "heap spray" reclaims a freed *slab object* by re-allocating the same kmem
    cache. Page spray works one level lower: it targets the freed **page** itself. Once an
    entire slab is freed, the slab's backing page returns to the buddy/page allocator; any
    subsystem that requests fresh pages and copies attacker data into them can reclaim that
    exact page. The published *DirtyPage* model formalizes this: turn a reference-to-victim
    into a dangling reference to a freed *page*, then inject "page-level data" to corrupt the
    object. Because the model operates on whole pages, it is **agnostic to the victim object's
    type**, so one technique services UAF, double-free, and OOB bugs alike — and it sidesteps
    per-cache mitigations and RCU grace-period timing that frustrate object reuse.

The DirtyPage flow:

1. **Lay out the slab** — fill a slab page with padding objects around the vulnerable and
   victim objects (all on the same physical page).
2. **Free the whole slab** — free all objects while keeping a (now dangling) reference to the
   victim, so the page is discarded back to the page allocator.
3. **Recycle** — the freed slab page enters the buddy allocator's free lists.
4. **Spray pages** — allocate many controlled pages so one reclaims the freed page; the
   attacker-written page contents now overlap the victim object.

## Walkthrough

Two families of spray vector exist, distinguished by how user data reaches the page:

**Copy-write vectors** (kernel `copy_*_from_iter()` into freshly `alloc_page()`'d pages):

```c
/* pipe pages: each write can pull a fresh page and fill it with chosen bytes */
int p[2]; pipe(p);
char buf[4096]; memset(buf, 0x41, sizeof buf);   /* controlled page contents */
for (int i = 0; i < N; i++)
    write(p[1], buf, sizeof buf);                /* pipe_write -> alloc_page + copy */
```

- `pipe_write` → `alloc_page(GFP_HIGHUSER | __GFP_ACCOUNT)` stored in `struct pipe_buffer`.
- `alloc_skb_with_frags()` page frags, filled by `skb_copy_datagram_from_iter()` (sockets).
- `tun_build_skb` / `tap_alloc_skb` driver paths.

**Remap / zero-copy vectors** (kernel pages inserted into userspace, giving a stable window):

```c
/* AF_PACKET ring: packet_set_ring controls how many pages to allocate;
   packet_mmap maps them back to userspace via vm_insert_page() */
setsockopt(s, SOL_PACKET, PACKET_RX_RING, &req, sizeof req);
void *ring = mmap(NULL, len, PROT_READ|PROT_WRITE, MAP_SHARED, s, 0);
```

- `packet_set_ring` / `packet_mmap` (`pgv` page vectors), `io_uring_mmap`. These let the
  attacker *read back and rewrite* the reclaimed page directly through the user mapping.

The published static analysis enumerated ~21 page-spraying callsites across pipe, packet,
io_uring, and network-driver subsystems — a broad menu of controllable page allocators.

!!! warning
    Reclaim is probabilistic and order-sensitive: the freed page only re-serves if your spray
    requests the same allocation order and pressure as the slab's backing page. NUMA node, GFP
    flags, and per-CPU page caches all bias which page you get back — tune block/frag sizes to
    match the victim slab's page order.

## Detection

Bursts of page-backed allocations (large numbers of pipe writes, AF_PACKET rings, or io_uring
buffers) immediately after a free, especially from unprivileged/namespaced contexts, are an
observable signal. Page-allocator accounting anomalies can corroborate.

## Mitigation

- Page-level isolation defenses (e.g. `CONFIG_SLAB_VIRTUAL`, dedicated virtual ranges per cache
  type) aim to keep freed slab pages from being remapped as foreign-type pages; same-type
  spray can still defeat naive variants.
- Reduce reachable spray vectors (seccomp on `AF_PACKET`, io_uring; restrict userns).

## References

- [Take a Step Further: Understanding Page Spray in Linux Kernel Exploitation (USENIX Security 2024)](https://www.usenix.org/system/files/usenixsecurity24-guo-ziyi.pdf)
- [Page Spray — arXiv HTML version](https://arxiv.org/html/2406.02624v1)
- [A novel page-UAF exploit strategy (Phrack 71)](https://phrack.org/issues/71/13)
