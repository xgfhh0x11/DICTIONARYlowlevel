# init_on_free

> Linux boot-time hardening that zeroes page-allocator and slab memory at free time, shrinking the lifetime of freed data to defeat infoleaks, cold-boot recovery, and use-after-free reads.

## Mechanism

`init_on_free` is controlled by the Kconfig option `CONFIG_INIT_ON_FREE_DEFAULT_ON` and the kernel command-line parameter `init_on_free=1` (disable with `init_on_free=0`). Setting `CONFIG_INIT_ON_FREE_DEFAULT_ON=y` has the effect of putting `init_on_free=1` on the command line by default.

When enabled, all page-allocator and slab-allocator memory is zeroed when it is freed. Like [`init_on_alloc`](init-on-alloc.md), it was introduced in Linux v5.3 (Alexander Potapenko, under the Kernel Self-Protection Project), and it is the upstream successor to grsecurity/PaX `PAX_MEMORY_SANITIZE`.

!!! note "Invariant enforced"
    Freed page/slab memory is wiped immediately, so data lifetime in memory is reduced: anything freed is zeroed at once. This eliminates many kinds of "uninitialized heap memory" flaws and heap-content exposures, and it makes live forensics or cold-boot memory attacks unable to recover freed memory contents. A use-after-free *read* of a freed object now returns zeroes instead of the object's former contents (note: it does not prevent the dangling pointer itself).

## Walkthrough

??? example "Enable and verify"
    Add the parameter to the kernel command line:

    ```
    init_on_free=1
    ```

    Confirm it is active:

    ```
    $ cat /proc/cmdline
    ... init_on_free=1 ...
    $ grep CONFIG_INIT_ON_FREE_DEFAULT_ON /boot/config-$(uname -r)
    CONFIG_INIT_ON_FREE_DEFAULT_ON=y
    ```

    Both options can be combined: `init_on_alloc=1 init_on_free=1`. With `CONFIG_INIT_ON_FREE_DEFAULT_ON=y`, the feature is on unless turned off with `init_on_free=0`.

!!! warning "Performance"
    `init_on_free` is more expensive than `init_on_alloc` because it touches "cold" memory areas at free time, incurring negative cache effects. Most cases see a 3-5% impact, with some synthetic workloads measured as high as 8%. This is the trade-off for the extra guarantee of reduced data lifetime.

Expected effect: after an object containing a secret (e.g. a key buffer) is freed, its bytes are immediately scrubbed. A later out-of-bounds or use-after-free read that lands in that region recovers zeroes, and a cold-boot/RAM-dump after the free no longer exposes the secret.

## Mitigation

`init_on_free` reduces the *impact* of use-after-free and uninitialized-read bugs but does not fix them. Combine with allocator-level UAF hardening such as [`slab-freelist-hardening`](slab-freelist-hardening.md) and copy-boundary checks like [`hardened-usercopy`](hardened-usercopy.md) for defense in depth.

## References

- [add init_on_alloc/init_on_free boot options (LWN.net)](https://lwn.net/Articles/791380/)
- [CONFIG_INIT_ON_FREE_DEFAULT_ON (Linux Kernel Driver DataBase)](https://cateee.net/lkddb/web-lkddb/INIT_ON_FREE_DEFAULT_ON.html)
