# QEMU MSI-X memory-region cache OOB write (CVE-2020-27821)

> A flaw in QEMU's memory-region cache initialization let an MSI-X table MMIO write reach an out-of-bounds offset, corrupting host memory adjacent to the cached region and crashing the QEMU process.

## Mechanism

!!! note "Isolation invariant: a cached MMIO mapping must cover the whole access it serves"
    QEMU speeds up repeated accesses to a `MemoryRegion` by building a `MemoryRegionCache` (via `address_space_cache_init()`), a precomputed translation of a guest address range into a host buffer. The implicit invariant is that every dispatched access falls *inside* the range the cache was initialized for, and that the cache length is computed honestly from the region size.

    In the vulnerable path the MSI-X table region's cache was initialized with a length that did not faithfully bound the table, so a guest-driven MMIO write into the MSI-X table (`msix_table_mmio_write()` in `hw/pci/msix.c`) could resolve to an offset *past* the intended table backing store. Because the write index derives from a guest-controlled MMIO address and the cache failed to clamp it, the store lands in host heap memory adjacent to the cached region. This crosses the guest→host boundary because the corrupting write executes in the **host** QEMU process address space, not guest RAM. The class is a classic out-of-bounds write — see ../primitive/out-of-bounds-write.md.

## Walkthrough

This is disclosed, patched material (CVE-2020-27821, fixed in QEMU 5.2.0 by commit `4bfb024bc76973d40a359476dc0291f46e435442`). The flaw was introduced in QEMU 3.0 when the MSI-X table path adopted the memory-region cache. The path below is conceptual, from the public advisory and commit.

1. The guest owns a PCI device whose MSI-X capability is emulated by QEMU. The MSI-X table lives in a dedicated `MemoryRegion` backed by a host buffer.

2. QEMU initializes a `MemoryRegionCache` for that region. Owing to the off-by-one / size-handling defect in the cache init, the cached length does not correctly bound the table backing buffer.

3. The guest issues an MMIO write whose address targets an entry near the end of the MSI-X table window. The handler `msix_table_mmio_write()` computes the destination from the guest-supplied offset.

    ??? example "Conceptual shape (not a working exploit)"
        ```
        guest MMIO write to MSI-X table window
          -> msix_table_mmio_write(addr, val)
               # addr-derived index trusted against a mis-sized cache
          -> store into cached host buffer at out-of-range offset
               # write lands just past the table's backing allocation
        ```

4. The store writes outside the cached buffer. In practice this corrupts adjacent host heap metadata or neighbouring allocations, and the QEMU process faults (DoS). The advisory scopes impact as a guest-triggered host crash.

!!! warning "Historical / patched"
    For authorized defensive research and regression testing only. The fragment shows the *boundary-violation shape*, not a weaponized end-to-end host code-execution chain. Do not run untrusted guests against unpatched QEMU.

## Detection

- **Crash signature:** a QEMU SIGSEGV/SIGABRT with a backtrace through `msix_table_mmio_write` / `address_space_*cache*` is the canonical fingerprint. Under glibc, an out-of-bounds heap store often surfaces later as `malloc(): corrupted` / `free(): invalid pointer` aborts rather than at the write itself.
- **ASAN builds:** an ASAN/sanitizer QEMU build reports a `heap-buffer-overflow WRITE` rooted in the MSI-X table MMIO write path — the most direct evidence for fuzzing/regression harnesses.
- **Telemetry:** a guest performing dense MMIO writes against the tail of a device's MSI-X table window (especially with no functional reason) is anomalous and observable from the device model or qtest tracing.
- **Fuzzing:** structured PCI/MMIO device fuzzing (qtest + libFuzzer) that walks MSI-X BAR offsets reproduces this class quickly. See ../hypervisor/hypercall-fuzzing.md.

## Mitigation

- **Patch:** update to QEMU 5.2.0 or later (or a distro backport) carrying commit `4bfb024bc76973d40a359476dc0291f46e435442`, which corrects the memory-region cache length/bounds handling.
- **Defense in depth:** prefer paravirtualized virtio devices where the emulated device's MSI-X table is not strictly required; minimize the emulated device surface in the machine type.
- **Confinement:** run QEMU sandboxed (`-sandbox on` seccomp, dedicated unprivileged uid, SELinux/sVirt) so a corrupted/aborted device model cannot pivot beyond the VM's own process.
- **Build hardening:** ship QEMU with the toolchain hardening the distro provides (`_FORTIFY_SOURCE`, stack protector, full RELRO, ASLR/PIE) so adjacent-write corruption is more likely to abort than to be steered.
- **Operational:** treat a single guest crashing the host QEMU process as a security event, not a stability blip.

## References

- [CVE-2020-27821 — NVD](https://nvd.nist.gov/vuln/detail/CVE-2020-27821)
- [oss-security: CVE-2020-27821 disclosure](http://www.openwall.com/lists/oss-security/2020/12/16/6)
- [Red Hat Bugzilla 1902651 — CVE-2020-27821 QEMU OOB write in MSI-X table](https://bugzilla.redhat.com/show_bug.cgi?id=1902651)
- [Ubuntu CVE-2020-27821](https://ubuntu.com/security/CVE-2020-27821)
