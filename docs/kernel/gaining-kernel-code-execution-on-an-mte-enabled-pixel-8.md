# Gaining kernel code execution on an MTE-enabled Pixel 8 (GPU MTE bypass)

> A logic/race bug in the Arm Mali GPU driver's JIT memory management (CVE-2023-6241) that yields a GPU-reachable freed page and bypasses MTE because corruption happens through the GPU, not a tagged CPU pointer.

## Mechanism

!!! note "Why MTE does not catch it"
    The bug is a logic/race in the Arm Mali GPU driver's JIT memory management
    (`kbase_jit_grow`) on CSF-enabled GPUs (Pixel 7/8). When `kbase_jit_grow()`
    temporarily drops `kctx->reg_lock` during pool growth, a concurrent GPU page
    fault can change the region's committed page count (`nents`), invalidating
    cached `old_size`/`delta` values. This desynchronizes the physical `pages`
    array from the GPU virtual mappings, leaving freed pages still reachable via
    the GPU. It **bypasses MTE** because access is through the GPU to physical
    addresses directly — no tagged CPU pointer is dereferenced, so MTE's
    tag-check on pointer dereferences never applies. (See
    [MTE as implemented](../mitigation/mte-as-implemented.md).)

## Walkthrough

Conceptual reproduction drawn from the GitHub Security Lab writeup.

1. Begin a JIT region grow and induce a GPU page fault during the unlocked
   window to desync mapping vs. backing pages, creating "unmapped gaps."
2. Trigger a secondary fault that maps pages after the gap region.
3. Use a JIT free/shrink command (`BASE_KCPU_COMMAND_TYPE_JIT_FREE`) to shrink
   into the gap.
4. The MMU teardown skips unmapping the gap, leaving freed physical pages still
   GPU-accessible (the [use-after-free](../primitive/use-after-free.md)).
5. Cause the freed backing pages to be reused as GPU page-table directories
   (PGDs).
6. Edit page-table entries through the stale GPU mapping to gain arbitrary kernel
   physical R/W, then disable SELinux and gain root.

## Detection

- Untrusted apps issuing tight sequences of JIT alloc/grow/free KCPU commands on
  the Mali device.
- Concurrent GPU page faults coinciding with JIT grow operations (race
  signature).
- kbase MMU teardown anomalies / page-table inconsistencies in GPU driver logs.
- SELinux enforcing flips or root escalation originating from a sandboxed app.
- On instrumented / test builds, GPU memory-access faults to freed pages.

## Mitigation

- Update the Arm Mali driver to r47p0 (released Dec 14 2023) or later; apply the
  March 2024 Android security bulletin.
- Recognize that MTE alone does **not** cover coprocessor (GPU) direct physical
  access — pair MTE with patching and GPU page-table-integrity defenses.
- Restrict GPU device access from untrusted app domains via SELinux where
  feasible.
- Vendor fix: ensure locking covers the full JIT grow/teardown path so committed
  page counts cannot change mid-operation.
- Keep CSF-enabled devices (Pixel 7/8) on current firmware.

## References

- [Gaining kernel code execution on an MTE-enabled Pixel 8 — GitHub Security Lab](https://github.blog/security/vulnerability-research/gaining-kernel-code-execution-on-an-mte-enabled-pixel-8/)
- [GHSL-2023-224: Freed GPU memory access in Arm Mali GPU driver (CVE-2023-6241)](https://securitylab.github.com/advisories/GHSL-2023-224_Arm_Mali/)
