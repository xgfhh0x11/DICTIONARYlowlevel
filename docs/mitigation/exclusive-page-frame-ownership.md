# eXclusive Page Frame Ownership

> Make each physical page frame owned exclusively by kernel or user, unmapping user pages from the kernel direct map so the kernel can't reach attacker data through it — defeating ret2dir.

## Mechanism

!!! note
    The kernel keeps a linear "direct map" (physmap) of all physical memory that
    is kernel-accessible. **ret2dir** abuses this: place a payload in a userspace
    page, resolve its physical address (e.g. via `/proc/<pid>/pagemap`), and
    redirect kernel execution/access to that page through its direct-map alias —
    sidestepping SMEP/SMAP/PXN, which only police the *userspace* virtual
    mapping. XPFO enforces **exclusive ownership**: when a page is allocated for
    userspace, its direct-map entry is removed, so the kernel has no alias to
    jump to or read. When the kernel legitimately needs the page
    (`copy_to_user`/`copy_from_user`), the mapping is temporarily restored and
    then torn down again.

This closes the ret2dir alias entirely. The cost is TLB pressure and map/unmap
churn; XPFO was never merged mainline.

## Walkthrough

The ret2dir primitive XPFO kills:

```text
1. spray a userspace page with payload
2. read its PFN from /proc/self/pagemap
3. kva = page_offset_base + (pfn << PAGE_SHIFT)   ; direct-map alias
4. hijack control flow / corrupt a pointer to kva
```

With XPFO on, `kva` is **unmapped** for user-owned pages, so the kernel
dereference/execution faults instead of hitting attacker data.

??? example "Performance characteristics (LWN)"
    Up to ~3% worst case; kernel-build slowdown ~2.5%. Overhead comes from
    repeated map/unmap, zeroing freed user pages, and **eliminating huge-page
    mappings** from the direct map (split into 4K pages), which raises TLB
    pressure.

## Mitigation

XPFO specifically defeats ret2dir; it does not stop
ret2usr (handled by SMEP/SMAP) or pure in-kernel ROP.
Because of the TLB/huge-page cost the patches went through many RFC revisions
without landing mainline, so production kernels rely on SMAP +
[KPTI](kpti.md) + randomization instead. Where unmapping is incomplete
(transient remaps during copy_to_user, TLB-flush elision), race-window or
stale-TLB bypasses have been raised in review. Compare
XPFO via physmap spraying.

## References

- [Exclusive page-frame ownership — LWN.net](https://lwn.net/Articles/700647/)
