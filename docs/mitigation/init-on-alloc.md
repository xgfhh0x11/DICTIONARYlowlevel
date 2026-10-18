# init_on_alloc

> Linux boot-time hardening that zeroes page-allocator and slab memory at allocation time, killing a large class of uninitialized-heap-memory information leaks.

## Mechanism

`init_on_alloc` is controlled by the Kconfig option `CONFIG_INIT_ON_ALLOC_DEFAULT_ON` and the kernel command-line parameter `init_on_alloc=1` (disable with `init_on_alloc=0`). Setting `CONFIG_INIT_ON_ALLOC_DEFAULT_ON=y` has the effect of putting `init_on_alloc=1` on the command line by default.

When enabled, all page-allocator and SL[AU]B (slab) allocations are filled with zeroes before they are handed back to the caller. The feature was merged in Linux v5.3 (work by Alexander Potapenko, reviewed under the Kernel Self-Protection Project / Kees Cook). It is the upstream descendant of grsecurity/PaX `PAX_MEMORY_SANITIZE`.

!!! note "Invariant enforced"
    Any memory returned by the page allocator or slab allocator is guaranteed to be initialized with zeroes. A kernel code path that copies an allocation to userspace before fully populating it therefore leaks zeroes instead of stale heap contents, removing the "uninitialized heap memory" infoleak primitive for that allocation.

The performance impact varies by workload; most cases see <1% impact, though some synthetic workloads have measured as high as 7%. Because `init_on_alloc` only touches memory that is about to be used (and thus pulled into cache anyway), it is significantly cheaper than `init_on_free`.

## Walkthrough

??? example "Enable and verify"
    Add the parameter to the kernel command line (e.g. via GRUB `GRUB_CMDLINE_LINUX`):

    ```
    init_on_alloc=1
    ```

    Confirm it is active at runtime:

    ```
    $ cat /proc/cmdline
    ... init_on_alloc=1 ...
    ```

    Check the compiled-in default:

    ```
    $ grep CONFIG_INIT_ON_ALLOC_DEFAULT_ON /boot/config-$(uname -r)
    CONFIG_INIT_ON_ALLOC_DEFAULT_ON=y
    ```

    When `CONFIG_INIT_ON_ALLOC_DEFAULT_ON=y`, the feature is on unless explicitly turned off with `init_on_alloc=0`.

!!! warning "Scope"
    `init_on_alloc` zeroes memory at *allocation* time only. It does not shorten the lifetime of sensitive data after a free; for that, pair it with [`init_on_free`](init-on-free.md). It also operates at allocator granularity (page/slab), so it does not address uninitialized *stack* variables — see compiler-driven auto-init such as [`stack-variable-auto-init`](stack-variable-auto-init.md) and [`structleak-structure-auto-init`](structleak-structure-auto-init.md).

Expected effect: a driver bug that `copy_to_user()`s a freshly `kmalloc()`'d structure without initializing every field now discloses zero bytes for the unset fields instead of whatever previously occupied that slab object.

## Detection

There is no runtime "attack" to detect; presence of the hardening is observable via `/proc/cmdline` and the kernel config. Pre-existing uninitialized-memory bugs are best surfaced at development time with KMSAN/MSAN-style instrumentation rather than relying on `init_on_alloc`, which masks the symptom (the leak) rather than the bug.

## References

- [add init_on_alloc/init_on_free boot options (LWN.net)](https://lwn.net/Articles/791380/)
- [CONFIG_INIT_ON_ALLOC_DEFAULT_ON (Linux Kernel Driver DataBase)](https://cateee.net/lkddb/web-lkddb/INIT_ON_ALLOC_DEFAULT_ON.html)
