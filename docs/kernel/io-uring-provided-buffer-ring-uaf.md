# io_uring provided-buffer ring UAF (CVE-2024-0582)

> Registering a provided buffer ring with `IOU_PBUF_RING_MMAP`, mapping it, then unregistering it frees the ring's pages while the userspace mapping stays valid — a freed-page read/write primitive.

## Mechanism

A provided buffer ring is registered with `IORING_REGISTER_PBUF_RING`. With the `IOU_PBUF_RING_MMAP` flag the *kernel* allocates the ring's backing pages (rather than the application supplying them), and userspace `mmap`s them.

!!! note
    Registration via `io_register_pbuf_ring()` → `io_alloc_pbuf_ring()` calls `__get_free_pages()` and sets `bl->is_mapped`/`bl->is_mmap` on the `io_buffer_list`. The user mapping is created by `io_uring_mmap()` with `remap_pfn_range()` and the `VM_PFNMAP` flag, which tells the kernel *not* to reference-count these pages. On unregister, `io_unregister_pbuf_ring()` → `__io_remove_buffers()` frees the pages with `free_compound_page()` — but nothing checks whether userspace still has them mapped. Because `VM_PFNMAP` suppressed refcounting, the freed pages remain mapped and writable from userspace: a UAF spanning whole pages.

!!! warning
    Page-granularity UAF read/write is far stronger than a typical object UAF — the attacker keeps reading and writing multiple freed pages as the allocator reuses them for new objects.

## Walkthrough

From the Exodus Intelligence write-up:

1. Register a provided buffer ring with `IOU_PBUF_RING_MMAP`.
2. `mmap()` the ring into userspace.
3. Unregister the ring — the pages are freed, but the mapping stays valid (freed-page R/W).
4. Reallocate the freed pages: exhaust the `filp` cache by opening `/etc/passwd` many times across child processes so the page allocator hands the freed pages back as backing for new `struct file` objects.
5. Through the still-valid mapping, locate a `struct file` (search for the `ext4_file_operations` pointer), then flip `f_mode` to enable write on a read-only-opened file and adjust `f_pos` to append — a data-only privilege escalation.

The bug was patched in stable 6.6.5 (8 Dec 2023) but not ported into Ubuntu's kernel until 6.5.0-21 (22 Feb 2024), leaving a ~2.5-month "patch gap" 0day window.

## Detection

KASAN flags use-after-free on the reclaimed pages once an object is allocated into them. Registering a pbuf ring with `IOU_PBUF_RING_MMAP`, mapping it, and unregistering while keeping the mapping is the observable sequence.

## Mitigation

Update to a kernel that validates the mapping/free relationship for `IOU_PBUF_RING_MMAP` rings. Restricting unprivileged io_uring (`io_uring_disabled`) removes the registration path. Generic page-spray hardening reduces the reliability of the reclaim step.

## References

- [Mind the Patch Gap: Exploiting an io_uring Vulnerability in Ubuntu (Exodus Intelligence)](https://blog.exodusintel.com/2024/03/27/mind-the-patch-gap-exploiting-an-io_uring-vulnerability-in-ubuntu/)
- [CVE-2024-0582 — writeup and exploit strategy (oss-security)](https://www.openwall.com/lists/oss-security/2024/04/24/3)
- [Red Hat Bugzilla 2254050 (CVE-2024-0582)](https://bugzilla.redhat.com/show_bug.cgi?id=2254050)
