# Spice / treadm1ll (CVE-2018-4344)
> The "LightSpeed" XNU `lio_listio()` race condition — a double-free on `kalloc.16` that tihmstar's treadm1ll jailbreak turned into a fake Mach port and a kernel task port on iOS 11.4.1.

## Mechanism

!!! note
    **Bug class:** a race condition in XNU's POSIX async-I/O syscall `lio_listio()` caused by improper state management of the `aio_lio_context` lifecycle, producing a **use-after-free / double-free**. CVE-2018-4344, nicknamed *LightSpeed*.

`lio_listio()` allocates a small `aio_lio_context` (from the `kalloc.16` zone) to track a batch of async I/O requests. Worker threads free the context when their work completes. A racy path in the syscall *also* frees the context if it believes no operations remained outstanding. The invariant that "exactly one party frees the context" is not enforced: if submitted work completes on a worker thread *before* the syscall's own check runs, the syscall frees an object that has already been (or will be) freed — a dangling `kalloc.16` pointer the attacker can reclaim.

The security boundary crossed: a freed-and-reclaimed kernel object can be made to overlap an **out-of-line (OOL) Mach ports array** that is *also* `kalloc.16`-sized. By winning the race and reclaiming the slot with attacker-controlled bytes, the attacker obtains a **receive right to a fake Mach port** whose contents it fully controls — the standard pivot toward a fake [kernel-task-port](kernel-task-port.md) and kernel read/write.

!!! warning
    treadm1ll relies on userland dereferences for parts of the fake-port construction, so it does **not** work where PAN (Privileged Access Never) is enforced — it targets pre-PAN A7–A9(X) devices.

## Walkthrough

(High-level, per tihmstar's treadm1ll release and the Project Zero survey of iOS kernel exploits.)

1. **Trigger thread.** Call `lio_listio()` in a tight loop to allocate the `kalloc.16` context and race to free it twice.
2. **Reclaim thread.** Repeatedly send a Mach message carrying an OOL ports array (also `kalloc.16`), then immediately spray many `kalloc.16` allocations — via [iosurface-property-spray](iosurface-property-spray.md) — containing a pointer to a **fake Mach port** crafted in userspace, then receive the OOL ports.
3. **Win the race.** The double-free frees the OOL ports array slot; the spray reallocates it with the attacker's fake ports array. Receiving the message yields a receive right to the fake port (see [fake-mach-port-fakeport](fake-mach-port-fakeport.md)).
4. **Disclose an address.** Register a second Mach port as a notification port to leak its kernel address, defeating layout uncertainty.
5. **Build R/W.** Convert the controlled fake port into a kernel read primitive (e.g. via `pid_for_task()`), locate kernel objects, and forge a fake kernel task port for full kernel read/write.

??? example "Same bug, later regression"
    iOS 12 patched LightSpeed but did not fix the root cause and introduced a memory leak; the iOS 13 change that fixed the leak reintroduced the vulnerable behavior — this regression is the [tachy0n-unc0ver](tachy0n-unc0ver.md) bug (CVE-2020-9859).

## Detection

- **Telemetry of repeated `lio_listio()` under heavy threading** racing against Mach message send/receive plus large `IOSurface` property sprays is a strong behavioral signature of `kalloc.16` reclaim attempts.
- **Zone corruption / panic logs.** Double-free of a `kalloc.16` element manifests as freelist corruption or `zone_require`-style panics; collect and triage iOS panic logs for these from untrusted apps.
- **Fake-port indicators.** Mach ports whose backing memory resolves outside expected kernel zones (post-mitigation `zone_require` checks) are evidence of fake-port construction.

## Mitigation

- **Apple's patch (iOS 12 / CVE-2018-4344).** Corrects `aio_lio_context` lifecycle so only one party frees the context; the definitive fix later landed via the CVE-2020-9859 patch (iOS 13.5.1) using an `io_issued`/`free_context` accounting flag.
- **kheap separation & zone sequestering (iOS 14+).** Splitting user-data from kernel-object zones and using single-purpose zone pages breaks the cross-type `kalloc.16` reclaim this exploit depends on.
- **PAC and signed `ipc_kmsg`.** Pointer Authentication and signed Mach message structures raise the cost of forging a usable fake port.
- **PAN.** Privileged Access Never blocks the userland-dereference path treadm1ll uses on older silicon.

## References

- [tihmstar/treadm1ll (GitHub)](https://github.com/tihmstar/treadm1ll)
- [Project Zero — A survey of recent iOS kernel exploits (treadm1ll / LightSpeed)](https://projectzero.google/2020/06/a-survey-of-recent-ios-kernel-exploits.html)
- [NVD / vulners: CVE-2018-4344](https://vulners.com/cve/CVE-2018-4344)
- [Synacktiv — The fix for CVE-2020-9859 and the LightSpeed vulnerability](https://www.synacktiv.com/en/publications/the-fix-for-cve-2020-9859-and-the-lightspeed-vulnerability)
