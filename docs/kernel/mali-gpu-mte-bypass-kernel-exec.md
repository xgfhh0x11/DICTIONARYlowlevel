# Mali GPU MTE bypass kernel exec (CVE-2023-6241)

> A JIT-grow race in Arm's Mali CSF driver leaves freed GPU backing pages still mapped; because the GPU reaches physical memory directly through the IOMMU, the resulting page UAF bypasses MTE entirely and reaches arbitrary kernel code execution on an MTE-enabled Pixel 8.

## Mechanism

!!! note "MTE checks pointer dereferences — the GPU touches physical memory, not tagged pointers"
    Arm's Memory Tagging Extension (MTE) colors memory in 16-byte granules and
    stores a 4-bit tag in the top bits of each pointer; on dereference the CPU
    checks the pointer's tag against the granule's tag, catching use-after-free
    and overflow at access time. The protection is fundamentally about **CPU
    pointer dereferences**.

    CVE-2023-6241 is a use-after-free in JIT memory under the
    **`MALI_USE_CSF`** (Command Stream Frontend) configuration. The bug lives in
    **`kbase_jit_grow()`**, reached from `kbase_jit_allocate()` when a previously
    freed JIT region is reused and must grow its physical backing. To allocate
    pages, `kbase_jit_grow` **temporarily drops the region lock**
    (`kbase_gpu_vm_lock` / the reg lock) while it tops up the memory pool. During
    that window a concurrent **GPU page fault** runs
    `kbase_mmu_page_fault_worker()` → `page_fault_try_alloc()`, which independently
    grows the same region and changes `reg->gpu_alloc->nents` (the committed page
    count).

    The function captured `old_size`/`delta` *before* dropping the lock, so when
    it resumes it uses **stale values**: `kbase_alloc_phy_pages_helper_locked()`
    and `kbase_mem_grow_gpu_mapping()` operate on an inconsistent `nents`. The net
    effect is that some **physical backing pages are freed while remaining mapped
    into the GPU address space** — a page-level UAF reachable by the GPU.

    Here is why MTE is irrelevant: the exploit author states *"by using the GPU to
    access physical addresses directly, I'm able to completely bypass the
    protection that MTE offers,"* and *"while MTE protects against dereferences of
    pointers against inconsistent memory blocks, the exploit does not rely on any
    of such dereferencing at all."* The **GPU/IOMMU walks page tables and reads
    physical memory without any MTE tag check**. So when the freed pages are
    reclaimed back into the Mali pool and handed out as **Page Global Directories
    (PGDs)**, GPU jobs rewrite the GPU page tables and gain arbitrary
    physical-memory mapping — kernel R/W and code execution — with no tagged-CPU
    dereference for MTE to catch.

## Walkthrough

The exploit was demonstrated on a **Pixel 8** running the **November patch**,
with MTE enabled on both kernel and userspace.

```c
/* 1. Reuse a freed JIT region so kbase_jit_allocate() takes the grow path
 *    and enters kbase_jit_grow() (which will drop the lock to get pages). */
submit_jit_alloc_softjob(fd, /* id reusing a previously freed region */);
```

!!! warning "The race is against the GPU's own fault handler"
    The second racer is not another syscall thread but the **GPU page-fault
    worker**. While `kbase_jit_grow` has dropped the lock to refill the pool, a
    deliberately induced GPU fault drives `kbase_mmu_page_fault_worker` →
    `page_fault_try_alloc`, mutating `reg->gpu_alloc->nents`. Winning means the
    grow logic resumes with stale `old_size`/`delta`.

```c
/* 2. From a second context/thread, fault the SAME region's GPU mapping so the
 *    fault worker grows it concurrently, desynchronising nents. */
touch_unbacked_gpu_address(region_va);   /* -> GPU page fault */
```

??? example "From stale-nents page UAF to kernel code execution (no MTE involved)"
    ```text
    kbase_jit_grow(): capture old_size, delta
                      drop kbase_gpu_vm_lock --------------------+
                                                                 | race window
        GPU fault -> kbase_mmu_page_fault_worker                 |
                  -> page_fault_try_alloc: grows region, nents++ |
                      reacquire lock <-------------------------- +
        kbase_alloc_phy_pages_helper_locked() / kbase_mem_grow_gpu_mapping()
            use STALE old_size/delta  -> pages freed but still GPU-mapped
                      |
                      v
    Reclaim freed pages into Mali pool -> handed out as a PGD (GPU page table)
                      |
                      v
    GPU job writes the PGD -> map arbitrary physical pages into GPU space
                      |
                      v
    Arbitrary kernel R/W -> overwrite kernel code / creds, disable SELinux -> root
    ```

    Because every write happens through the **GPU/IOMMU against physical
    addresses**, MTE (a CPU pointer-tag mechanism) never gets a chance to fault.

Expected behavior on a **patched** driver (Mali **r47p0**, public 2023-12-14;
Android Security Bulletin March 2024): `kbase_jit_grow` re-reads its size inputs
after reacquiring the lock (or holds it across the grow), so the stale-`nents`
window is closed and no page is left freed-yet-mapped.

## Detection

- **Patch level.** Mali kbase ≥ **r47p0**; on Pixel 8, the **March 2024**
  Android security update. CSF (`MALI_USE_CSF`) Valhall / 5th-gen GPUs are the
  affected configuration.
- **Behavioral.** Unprivileged use of `/dev/mali0` that interleaves JIT
  alloc/grow soft-jobs with *deliberately induced GPU page faults* on the same
  region — a userland thread racing the GPU fault worker — is the core signal,
  especially when followed by Mali-pool sprays aimed at capturing freed pages as
  PGDs.

## Mitigation

- Apply the Arm fix to `kbase_jit_grow` that eliminates the stale-`nents`
  race (consistent page accounting across the lock drop).
- Architectural defense in depth: do **not** draw GPU MMU page-table pages
  (PGDs) from a pool shared with reclaimable user GPU memory, so a page UAF
  cannot be promoted into a page-table-control primitive.
- Recognize MTE's scope: it does not cover DMA/IOMMU-capable peripherals.
  Threat models for GPU drivers must assume MTE-blind physical access by the
  device.

## References

- [GHSL-2023-224: Freed GPU memory access in Arm Mali GPU driver — CVE-2023-6241](https://securitylab.github.com/advisories/GHSL-2023-224_Arm_Mali/)
- [GitHub Security Lab — Gaining kernel code execution on an MTE-enabled Pixel 8 (Man Yue Mo)](https://github.blog/security/vulnerability-research/gaining-kernel-code-execution-on-an-mte-enabled-pixel-8/)
