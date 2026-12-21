# Mali GPU IOMMU race (CVE-2022-38181)

> A leftover JIT-eviction use-after-free in Arm's Mali kbase driver lets a freed GPU memory region's backing pages be reused as GPU page-table directories, turning a page-level UAF into arbitrary physical-memory access and kernel code execution on a Pixel 6 — with no classic control-flow hijack.

## Mechanism

!!! note "A dangling reference that survives reclaim, then a page reused as a page table"
    Arm's Mali "kbase" driver offers **JIT (Just-In-Time) memory**: GPU
    allocations the driver can grow, shrink, and *evict* under memory pressure.
    Each JIT region is a `kbase_va_region`, and when it is handed out the driver
    keeps a back-reference in the per-context array `kctx->jit_alloc[info->id]`.
    JIT regions live on three lists: `jit_active_head` (in use),
    `jit_pool_head` (reusable), and `jit_destroy_head` (pending delete).

    The invariant that breaks is simple: **every pointer to an object must be
    cleared before that object is freed.** An app can mark a JIT region
    *evictable* with `KBASE_IOCTL_MEM_FLAGS_CHANGE` (setting `KBASE_REG_DONT_NEED`),
    which puts it on the eviction list. Under direct reclaim the shrinker calls
    `kbase_mem_evictable_reclaim_scan_objects` → `kbase_jit_backing_lost`, which
    frees the region's backing pages. But **the reference in `jit_alloc` from
    when the JIT memory was allocated persists** — a dangling pointer "still holds
    out against the clean-up logic." A later `kbase_jit_free` then operates on a
    region whose backing has already been reclaimed.

    Because the leaked memory is *GPU* memory, exploitation never needs to forge
    a kernel object or hijack control flow. The freed **backing pages** are the
    UAF target. If those physical pages are reclaimed back into the Mali memory
    pool and handed out as **Page Global Directories (PGDs)** — the GPU's own
    page tables that the device's IOMMU/MMU walks — then any GPU job that still
    references the stale mapping can *write to the page tables themselves*. That
    converts a page-level UAF into **arbitrary physical-page mapping into the GPU
    address space**, i.e. arbitrary kernel read/write, defeating CFI-style
    mitigations because there is no corrupted return address or function pointer
    in the classic sense.

## Walkthrough

The bug is reached entirely from an unprivileged Android app holding a
`/dev/mali0` fd. The hard part is *timing the reclaim* so the dangling
`jit_alloc` reference is left behind, then *catching the freed pages*.

```c
/* 1. Allocate a JIT region; the driver records it in kctx->jit_alloc[id]. */
ioctl(fd, KBASE_IOCTL_JIT_INIT, &jit_init);
/* JIT allocations are requested via a GPU "soft job" (KBASE_JD_REQ_SOFT_JIT_ALLOC). */

/* 2. Mark the region evictable so reclaim can free its backing pages. */
struct kbase_ioctl_mem_flags_change chg = {
    .gpu_va = region_va,
    .flags  = KBASE_REG_DONT_NEED,   /* -> placed on the evict list */
    .mask   = KBASE_REG_DONT_NEED,
};
ioctl(fd, KBASE_IOCTL_MEM_FLAGS_CHANGE, &chg);

/* 3. Apply memory pressure (large mmap churn) to drive direct reclaim, which
 *    calls kbase_mem_evictable_reclaim_scan_objects -> kbase_jit_backing_lost
 *    and frees the backing pages -- while jit_alloc[id] still points at it. */
trigger_direct_reclaim_via_mmap();
```

The exploit confirms each step with an oracle rather than guessing timing:

!!! warning "Win the race by polling, not by sleeping"
    Man Yue Mo used `KBASE_IOCTL_MEM_QUERY` after each allocation "to check
    whether the JIT region is freed by `kbase_mem_evictable_reclaim_scan_objects`"
    — a deterministic signal that the dangling state was reached, removing the
    flakiness of a pure timing race.

Catching the freed pages avoids fake-object forgery entirely:

??? example "Reuse a legitimate region, then alias to keep the backing pages mapped"
    ```c
    /* 4. Replace the freed kbase_va_region with a *real* one from a normal
     *    allocation -- no forged kernel struct needed. */
    ioctl(fd, KBASE_IOCTL_MEM_ALLOC, &replacement);

    /* 5. Alias the replacement so the (now-freed) backing pages stay GPU-mapped
     *    even after kbase_jit_free tears down the primary mapping. */
    ioctl(fd, KBASE_IOCTL_MEM_ALIAS, &alias);

    /* 6. Free the JIT region (kbase_jit_free) via the dangling reference.
     *    The physical backing pages are now free *and* still GPU-reachable. */

    /* 7. Spray Mali memory-pool allocations so a freed page is handed back out
     *    as a GPU Page Global Directory (PGD). The stale GPU mapping now points
     *    *into the GPU page tables*. */

    /* 8. Submit a GPU job that writes through the stale mapping to edit the PGD,
     *    mapping arbitrary physical pages into GPU space -> arbitrary kernel R/W. */
    ```

    With arbitrary physical access the final stage overwrites kernel code /
    credentials and disables SELinux to land root — "no control-flow hijacking
    involved," so kernel CFI does not help.

Expected result on a **patched** driver (≥ r40p0, Pixel 6 Aug 2022 update): the
`jit_alloc` reference is properly cleared on eviction, so `kbase_jit_free`
operates on a valid region and the UAF window never opens.

## Detection

- **Patch level.** Mali kbase ≥ **r40p0**; on Pixel 6 / 6 Pro the **August 2022**
  Android security update. Devices stuck on older firmware (many Fire/FireTV and
  budget Android SoCs) remained exploitable, which is why public PoCs were ported
  widely.
- **Behavioral.** An unprivileged app opening `/dev/mali0` and combining
  `KBASE_IOCTL_JIT_INIT` + JIT soft-jobs + `KBASE_IOCTL_MEM_FLAGS_CHANGE`
  (`KBASE_REG_DONT_NEED`) with heavy `mmap`-driven memory pressure and repeated
  `KBASE_IOCTL_MEM_QUERY` polling is the signature reclaim-race pattern.

## Mitigation

- Apply the Arm fix that **clears the `jit_alloc` back-reference when a JIT
  region is evicted/freed**, closing the dangling-pointer window.
- Defense in depth: restrict GPU device-node access from untrusted app domains
  where the platform allows; ensure the GPU MMU/IOMMU page-table pages are not
  drawn from a pool shared with reclaimable user GPU memory.

## References

- [GHSL-2022-054: Use-after-free (UAF) in the Arm Mali Kernel driver — CVE-2022-38181](https://securitylab.github.com/advisories/GHSL-2022-054_Arm_Mali/)
- [GitHub Security Lab — Pwning the all Google phone with a non-Google bug (Man Yue Mo)](https://github.blog/security/vulnerability-research/pwning-the-all-google-phone-with-a-non-google-bug/)
- [github/securitylab — SecurityExploits/Android/Mali/CVE_2022_38181 (PoC)](https://github.com/github/securitylab/tree/main/SecurityExploits/Android/Mali/CVE_2022_38181)
