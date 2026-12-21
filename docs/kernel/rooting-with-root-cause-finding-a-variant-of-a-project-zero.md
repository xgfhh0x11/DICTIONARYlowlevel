# Rooting with root cause: finding a variant of a Project Zero bug (CVE-2022-46395)

> A page use-after-free in the Arm Mali GPU driver's imported-user-buffer handling, found as a variant of CVE-2022-36449 (Project Zero issue 2327), giving kernel code execution and root from an untrusted app.

## Mechanism

!!! note
    User applications share memory with the Mali GPU using `KBASE_IOCTL_MEM_IMPORT`,
    which creates a `kbase_va_region` of type `KBASE_MEM_TYPE_IMPORTED_USER_BUF`. The
    backing pages stay owned by user space and are *not* pinned at import time. They are
    pinned lazily when a GPU softjob that needs the resource runs: `kbase_jd_user_buf_map`
    calls `kbase_jd_user_buf_pin_pages`, which uses `get_user_pages` to take refcounts on
    the user pages so they are not freed mid-job.

    The invariant that breaks: the driver assumes the CPU/GPU mappings it creates over
    imported pages have the same lifetime as the pages. Root-cause analysis of
    CVE-2022-36449 revealed a deviation in how imported memory is managed — `vmap`-based
    mappings (`kbase_vmap_prot`) over imported pages, plus the sticky-resource
    map/unmap path, can be desynchronized from the actual page lifetime. The
    `KBASE_IOCTL_STICKY_RESOURCE_MAP` / `KBASE_IOCTL_STICKY_RESOURCE_UNMAP` ioctls
    adjust mapping usage counts without proper synchronization against the softjob
    that is concurrently mapping and writing the same pages. The result is that
    backing pages can be freed while the kernel still holds a live mapping to them:
    a classic page-level use-after-free.

This is a *variant*, not a re-report: CVE-2022-36449 was patched, but the same class of
imported-memory lifetime confusion survived in a neighbouring code path. Finding it came
from understanding *why* the original bug existed rather than just diffing the patch.

## Walkthrough

The exploit converts the page UAF into a kernel read/write primitive. At a high level:

```text
1. Import a user buffer:        KBASE_IOCTL_MEM_IMPORT  -> KBASE_MEM_TYPE_IMPORTED_USER_BUF
2. Make it "sticky":            KBASE_IOCTL_STICKY_RESOURCE_MAP
3. Submit a GPU softjob that pins+vmaps the imported pages
                                (kbase_jd_user_buf_map / kbase_vmap_prot)
4. Race STICKY_RESOURCE_UNMAP against the softjob to drop the pages
   while the kernel mapping is still live  -> page UAF
```

The race window between mapping creation and unmapping is very tight. The write-up uses
interrupt-driven scheduling (timerfd) to land the unmap inside the window reliably.

!!! warning
    The vulnerable behaviour only manifests for imported memory created *without* the
    `KBASE_REG_SHARE_BOTH` flag — i.e. pages that are not pinned at import time and are
    instead pinned lazily per-job. That is exactly the path the variant exercises.

Once a freed page is reused by the kernel, the exploit reclaims it as kernel-controlled
state. The write-up describes corrupting a `kbase_mem_phy_alloc` so that the
`gpu_mappings` field is zeroed, which lets an aliased region be shrunk: the backing pages
are removed while the alias mappings survive, re-deriving UAF access to freed pages. Those
pages are then reclaimed as page tables (PGDs) or `vmalloc`-backed kernel objects to build
arbitrary read/write, after which kernel code execution and root follow.

??? example "Primitive chain (conceptual)"
    ```text
    page UAF (imported pages freed under a live mapping)
        -> reclaim freed page as kbase_mem_phy_alloc metadata
        -> zero gpu_mappings  -> shrink aliased region
        -> backing pages removed, alias mappings remain (UAF again, controlled)
        -> reclaim freed pages as PGD / vmalloc kernel objects
        -> arbitrary kernel read/write -> kernel code execution -> root
    ```

## Detection

- Telemetry on `untrusted_app` access to the Mali device node combined with bursts of
  `KBASE_IOCTL_STICKY_RESOURCE_MAP` / `KBASE_IOCTL_STICKY_RESOURCE_UNMAP` around imported
  user buffers is a reasonable behavioural signal for this bug class.
- Tight timerfd-driven racing of the unmap path against softjob submission is anomalous
  for legitimate GPU clients.

## Mitigation

- Update to Arm Mali driver **r42p0** (publicly released 27 January 2023), which fixes the
  imported-memory lifetime handling.
- On Android, the fix shipped in the **May 2023** security update.
- Reported to Arm 17 November 2022; CVE-2022-46395 assigned 5 December 2022 (CVSS 9.3).
- Affected: Arm Mali GPU driver r40p0 and earlier (tested on Pixel 6, November 2022 patch level).

## References

- [Rooting with root cause: finding a variant of a Project Zero bug (GitHub Security Lab, Man Yue Mo)](https://github.blog/security/vulnerability-research/rooting-with-root-cause-finding-a-variant-of-a-project-zero-bug/)
- [GHSL-2022-127: Free memory access in Arm Mali — CVE-2022-46395](https://securitylab.github.com/advisories/GHSL-2022-127_Arm_Mali/)
