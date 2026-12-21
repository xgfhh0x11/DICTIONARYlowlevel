# The Android kernel mitigations obstacle race (CVE-2022-22057)

> A reference-counting use-after-free in the Qualcomm `kgsl` GPU driver, walked through the gauntlet of modern Android kernel mitigations.

## Mechanism

!!! note
    The security boundary crossed here is object lifetime. The Qualcomm `kgsl` driver
    manages GPU synchronization with a `kgsl_timeline` object that owns a list,
    `kgsl_timeline::fences`, of reference-counted `kgsl_timeline_fence` (a `dma_fence`)
    objects. The invariant a refcounted container must uphold is: *if you keep a pointer
    to a refcounted object, you must hold a reference for as long as you keep it.* The
    `fences` list violated this — it stored `kgsl_timeline_fence` pointers **without
    incrementing the fence refcount**.

When a fence is created (`kgsl_ioctl_timeline_fence_get`) it has refcount 1. Closing the
owning file descriptor drops that count to zero and runs `timeline_fence_release`, freeing
the fence — even though the timeline's `fences` list still points at it. A second thread
walking `&timeline->fences` (for example in `kgsl_ioctl_timeline_wait`) can then dereference
the freed object, and the destroy/wait paths race over `dma_fence_free`. The result is a
classic **[use-after-free](../primitive/use-after-free.md)** reachable from an unprivileged app holding
only a GPU device handle.

## Walkthrough

High-level reproduction from the GitHub Security Lab advisory and Man Yue Mo's writeup
(see References). Fragments are illustrative, not a working exploit.

1. **Win the race / widen the window.** The native race is tight. The author added a large
   number of `dma_fence` objects to the timeline so the lock-holding loop runs longer,
   then used scheduler control (CPU affinity, `SCHED_NORMAL` vs `SCHED_IDLE`) to bias
   preemption and make the free-vs-use ordering reliable.

2. **Reclaim the freed fence.** With the object freed, a heap spray (`sendmsg`,
   `signalfd`) reoccupies the slot so the dangling list pointer now reads attacker-shaped
   bytes, converting the UAF into a controllable corruption.

??? example "Conceptual race"
    ```text
    T1: kgsl_ioctl_timeline_destroy --> dma_fence_put --> refcount 0 --> free(fence)
    T2: kgsl_ioctl_timeline_wait    --> walk timeline->fences --> use(fence)  // freed
    ```

3. **Build a fake kernel heap.** The exploit leveraged a predictably addressed `ion`
   memory pool (`user_contig_region`) as a controlled region, then used double-free /
   freelist redirection to steer kernel allocations into it.

4. **KASLR + arbitrary R/W.** Corrupting an `ion_buffer` scatter-gather table mapped
   kernel pages back to userspace; reading an `ion_heap_ops` pointer yielded the KASLR
   slide. From there the author reached arbitrary kernel read/write, disabled SELinux,
   and executed commands via the kernel workqueue (`call_usermodehelper`).

The point of the writeup is not the bug but the **obstacle race** against mitigations,
covered below.

## Detection

- **GPU driver telemetry / EDR on device:** abnormal volumes of `kgsl` timeline ioctls
  (`*_TIMELINE_FENCE_GET`, `*_TIMELINE_WAIT`, `*_TIMELINE_DESTROY`) from a single
  zero-permission app, especially interleaved across threads pinned to specific CPUs.
- **Crash/oops signatures:** SLUB use-after-free splats, KASAN reports, or `dma_fence`
  refcount warnings (`refcount_t: underflow`) in `dmesg` / bugreport logs are strong
  signals during failed attempts.
- **Heap-spray heuristics:** bursts of `sendmsg`/`signalfd` allocations correlated with
  GPU ioctl storms; sudden SELinux-disabled state with no policy change.
- **Patch-state monitoring:** flag devices whose Android security patch level predates
  May 2022 on affected Snapdragon SoCs.

## Mitigation

- **Patch:** Fixed in the May 2022 Android Security Bulletin / Qualcomm Security Bulletin;
  ensure `ro.build.version.security_patch` is May 2022 or later.
- **Root cause fix:** the `fences` list must take a reference on each held
  `kgsl_timeline_fence` and drop it on removal — correct refcount ownership.
- **Defense in depth that this research had to defeat (and which raise the bar):**
  kernel control-flow integrity (**[kCFI](../mitigation/kernel-control-flow-integrity.md)**),
  stack/heap auto-initialization (`CONFIG_INIT_STACK_ALL_ZERO`),
  **[slab freelist randomization](../mitigation/slab-freelist-randomization.md)** and hardening,
  `kfree_rcu` deferred freeing, and Samsung **RKP** write-protecting credentials/SELinux.
- **Hardening guidance:** restrict GPU device-node access where feasible; enable KASAN in
  test builds; keep dedicated-cache / cross-cache hardening enabled.

## References

- [GHSL-2022-037: Use After Free in Qualcomm kgsl driver (CVE-2022-22057)](https://securitylab.github.com/advisories/GHSL-2022-037_msm_kernel/)
- [The Android kernel mitigations obstacle race — GitHub Security Lab (Man Yue Mo)](https://github.blog/security/vulnerability-research/the-android-kernel-mitigations-obstacle-race/)
