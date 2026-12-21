# tachy0n / unc0ver (LightSpeed)
> The regression that brought LightSpeed back: CVE-2020-9859, a double-free in XNU `lio_listio()` dropped as a 0-day in unc0ver 5.0.0 (iOS 13.0–13.5), patched by Apple in iOS 13.5.1.

## Mechanism

!!! note
    **Bug class:** the *same* `lio_listio()` `aio_lio_context` double-free as [spice-treadm1ll](spice-treadm1ll.md) (LightSpeed), reintroduced on iOS 13 as a **regression**. CVE-2020-9859 — Apple described it as a memory-consumption issue addressed with improved memory handling; CERT/CC tracks it as a double-free in `lio_listio()`.

The history is the key insight, not a new bug:

- iOS 12 patched the original LightSpeed (CVE-2018-4344) but **did not fix the root cause**, leaving a memory leak.
- iOS 13 fixed that leak — and in doing so **reverted to the old vulnerable behavior**. The original LightSpeed PoC triggers again on iOS 13. This is a regression (failed cross-branch patch maintenance), not a variant.

The invariant violated is identical: `lio_listio()` and its async worker threads disagree about who frees the `kalloc.16`-sized `aio_lio_context`. Under error conditions (NULL entries, `LIO_NOP`, exceeding request limits) the accounting of "issued" operations is wrong, so the syscall frees a context that a worker has already freed — a double-free reclaimable by an attacker spray. Reclaiming the slot with controlled bytes yields a **fake Mach port** and, from there, a fake [kernel-task-port](kernel-task-port.md).

## Walkthrough

(High-level, per Siguza's tachy0n writeup and the Project Zero survey.)

1. **Trigger.** Call `lio_listio()` in a loop in one thread to allocate the `kalloc.16` context and race to free it twice.
2. **Reclaim.** Spray `kalloc.16` via [iosurface-property-spray](iosurface-property-spray.md) — on iOS 13 the freed slot is reclaimed by `OSData` buffers carrying recognizable magic values (e.g. `0x4141…`), linked by unique keys so overlapping allocations can be identified.
3. **Overlap.** Create overlapping `OSData`/OOL-descriptor objects over the same kernel memory; free one and re-spray OOL Mach-port descriptors to install controlled fake-port/task contents (see [fake-mach-port-fakeport](fake-mach-port-fakeport.md)).
4. **Leak + R/W.** Recover kernel addresses from the controlled descriptor contents and build a kernel read/write primitive, then forge a fake kernel task port.

!!! warning
    The shipped exploit also stepped over the era's `zone_require` mitigation by formatting page headers so an out-of-`zone_map` page passed the check — illustrating that a coarse zone check is not a substitute for real allocator isolation.

??? example "Why it mattered"
    tachy0n shipped in unc0ver 5.0.0 (2020-05-23) as a 0-day on the then-current iOS. Apple shipped iOS 13.5.1 only days later (kernel built 2020-05-26).

## Detection

- **`lio_listio()` storm + IOSurface spray.** Heavy looping calls to `lio_listio()` racing Mach traffic and large `IOSurface`/`OSData` property sprays from an untrusted app is the behavioral signature.
- **Panic / zone-corruption logs.** `kalloc.16` double-free surfaces as freelist corruption or `zone_require` panics; harvest device panic logs.
- **Anomalous Mach ports.** Ports backed by memory failing post-fix zone/`zone_require` validation indicate fake-port construction.

## Mitigation

- **Apple's iOS 13.5.1 patch.** Reworks the cleanup path with explicit `io_issued` accounting and a `free_context` flag so the syscall frees the context only when no I/O was dispatched; once work is queued, only the worker frees it.
- **kheap separation, zone sequestering, PAC, signed `ipc_kmsg` (iOS 14+).** Break the cross-type `kalloc.16` reclaim and raise the bar for fake-port forgery.
- **Keep devices updated.** As a regression, the lesson is patch-hygiene: enforce regression tests across forked kernel branches; users should stay on patched iOS.

## References

- [Siguza — tachy0n writeup](https://blog.siguza.net/tachy0n/)
- [Synacktiv — The fix for CVE-2020-9859 and the LightSpeed vulnerability](https://www.synacktiv.com/en/publications/the-fix-for-cve-2020-9859-and-the-lightspeed-vulnerability)
- [Project Zero — A survey of recent iOS kernel exploits (tachy0n)](https://projectzero.google/2020/06/a-survey-of-recent-ios-kernel-exploits.html)
- [CERT/CC VU#127371 — XNU lio_listio() double-free](https://www.kb.cert.org/vuls/id/127371)
