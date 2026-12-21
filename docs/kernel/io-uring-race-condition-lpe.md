# io_uring race-condition LPE (CVE-2024-0582)

> An io_uring mmap'd provided-buffer ring is returned to the page allocator while userspace still has it mapped, so the attacker keeps read/write access to pages the kernel reuses — a page-level use-after-free giving arbitrary kernel R/W.

## Mechanism

io_uring 6.4 added *buffer rings*: `IORING_REGISTER_PBUF_RING` registers a ring of provided buffers. With the `IOU_PBUF_RING_MMAP` flag the kernel allocates the ring itself (rather than taking a user address): `io_register_pbuf_ring()` → `io_alloc_pbuf_ring()` calls `__get_free_pages()`, stores the result in the `io_buffer_list` (`bl->buf_ring`) and marks it `is_mmap`/`is_mapped`. Userspace then `mmap()`s those pages through the io_uring fd. Because the mapping is installed with `VM_PFNMAP`, the MM subsystem treats it as a raw page-frame-number mapping with no backing `struct page` refcount — the kernel does **not** track that userspace holds these pages.

!!! note
    The invariant violated is **a page must not be returned to the page allocator while a live userspace virtual mapping still points at it.** On `IORING_UNREGISTER_PBUF_RING`, `io_unregister_pbuf_ring()` → `__io_remove_buffers()` calls `free_compound_page()` to hand the pages back to the allocator. Nothing checks whether the earlier `mmap()` is still present (and with `VM_PFNMAP` there is no refcount to consult). The user keeps a valid PTE to physical pages the kernel now considers free and will hand to any other allocation — a page-level use-after-free.

!!! warning
    Unregister-then-keep-mapping turns a freed page into a stable arbitrary-read/write window: whatever object the kernel next places in that page (a slab, a page-table, a `struct file`) is directly readable and writable from userspace.

## Walkthrough

From the Exodus Intelligence writeup and the oss-security disclosure:

1. `io_uring_register(IORING_REGISTER_PBUF_RING)` with `IOU_PBUF_RING_MMAP` so `io_alloc_pbuf_ring()` allocates kernel pages for the ring.
2. `mmap()` the ring through the io_uring fd — the PTE is installed `VM_PFNMAP`, untracked.
3. `io_uring_register(IORING_UNREGISTER_PBUF_RING)` — `__io_remove_buffers()` frees the pages back to the allocator while the mapping survives.
4. Spray to make the kernel reuse those physical pages (e.g. exhaust the `filp` slab by opening many files so a slab lands in the freed pages), then read/write through the still-valid mapping.
5. Locate a `struct file` and flip its `f_mode` to add write permission (a data-only attack) to write a normally read-only file such as `/etc/passwd`, yielding root.

??? example "Affected versions and fix"
    Vulnerable: Linux 6.4–6.6.4 (Ubuntu 22.04 LTS / 23.10 until the 6.5.0-21 backport). Fixed by mainline commit `c392cbecd8eca4c53f2bf508731257d9d0a21c2d`, which adds an `io_buf_list` of `io_buf_free` entries to the io_uring context and defers freeing the ring pages until the io_uring context itself is destroyed — i.e. until no userspace mapping can exist.

## Detection

KASAN/page_owner anomalies where a userspace-mapped page is freed then reused; reads of kernel data through a user mapping after `IORING_UNREGISTER_PBUF_RING`. Practically, the 6.4–6.6.4 range with PBUF_RING + mmap + unregister is the signal.

## Mitigation

Update to ≥ 6.6.5 / apply `c392cbecd8ec`. Restrict io_uring where not needed (`kernel.io_uring_disabled=2` on 6.6+, or seccomp-deny `io_uring_register`).

## References

- [Mind the Patch Gap: Exploiting an io_uring Vulnerability in Ubuntu (Exodus Intelligence)](https://blog.exodusintel.com/2024/03/27/mind-the-patch-gap-exploiting-an-io_uring-vulnerability-in-ubuntu/)
- [CVE-2024-0582 — Linux kernel use-after-free vulnerability in io_uring, writeup and exploit strategy (oss-security)](https://www.openwall.com/lists/oss-security/2024/04/24/3)
- [CVE-2024-0582: io_uring page use-after-free vulnerability via buffer ring mmap (Red Hat Bugzilla)](https://bugzilla.redhat.com/show_bug.cgi?id=2254050)
