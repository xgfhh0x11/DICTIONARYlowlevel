# QEMU MSI-X MMIO OOB access (CVE-2020-13754)

> A crafted address in an MSI-X MMIO operation let a guest reach outside the emulated MSI-X region in `hw/pci/msix.c`, producing an out-of-bounds access and a host-side denial of service.

## Mechanism

!!! note "Isolation invariant: an MMIO dispatch must stay within the region it was sized for"
    QEMU registers each device's MMIO as a `MemoryRegion` with `MemoryRegionOps` callbacks and a declared size. The dispatch layer is supposed to clamp any guest access to the region's bounds before invoking the read/write callback. The invariant: the offset handed to a device callback is always `< region.size`.

    For the MSI-X table/PBA regions in `hw/pci/msix.c`, a defect in how the region size/access width interacted with the dispatch path let a guest present a *crafted address* in an MSI-X MMIO operation that resolved to an offset beyond the region's true backing extent. The callback then indexed the MSI-X table/PBA arrays past their end. Because the emulation runs in the **host** QEMU process, the over-range access reads/writes host memory outside the intended structure — an out-of-bounds access (../primitive/out-of-bounds-write.md). This is closely related conceptually to the cache-init bug in ../hypervisor/qemu-msi-x-memory-region-cache-oob-write.md, but the root cause here is address/bounds handling in the MMIO dispatch for the MSI-X region rather than the region cache.

## Walkthrough

Disclosed and patched as CVE-2020-13754 (`hw/pci/msix.c`, QEMU through 5.0.1; fixed in 5.0.1 plus follow-up regression fixes). Reported by Ren Ding and Hanqing Zhao (SSLab, Georgia Tech), Alexander Bulekov, and Anatoly Trosinenko. The path below is conceptual, from the public advisory.

1. The guest controls a PCI device with an emulated MSI-X capability; QEMU exposes the MSI-X table and PBA as MMIO regions.

2. The guest issues an MMIO access (read or write) whose address is crafted so that, after the dispatch-layer translation, the effective offset lands beyond the genuine size of the MSI-X table/PBA backing.

    ??? example "Conceptual shape (not a working exploit)"
        ```
        guest MMIO access to MSI-X window @ crafted address
          -> memory dispatch resolves offset >= region backing size
          -> msix table/PBA callback indexes past the array end
               # OOB read or write against host process memory
        ```

3. The device callback indexes the MSI-X array out of range. The access touches host memory outside the structure; QEMU typically faults and the process aborts (DoS). The advisory rates impact as a guest-triggered host crash (low severity, availability only).

!!! warning "Historical / patched"
    For authorized defensive research and regression testing only. The fragment shows the *out-of-bounds dispatch shape*, not a weaponized chain. Do not run untrusted guests against unpatched QEMU.

## Detection

- **Crash signature:** a QEMU SIGSEGV with a backtrace through the MSI-X MMIO read/write callbacks in `hw/pci/msix.c` is the canonical fingerprint.
- **ASAN builds:** sanitizer QEMU builds report a `heap-buffer-overflow` (READ or WRITE) rooted in the MSI-X table/PBA access path — the cleanest signal for fuzz/regression harnesses. This CVE was in fact surfaced by structured device fuzzing.
- **Telemetry:** a guest issuing MMIO to MSI-X BAR offsets that fall outside the advertised table/PBA size is anomalous and observable via qtest/MMIO tracing.
- **Fuzzing:** PCI MMIO fuzzers that sweep BAR offsets and access widths reproduce this class. See ../hypervisor/hypercall-fuzzing.md.

## Mitigation

- **Patch:** update to QEMU 5.0.1 or later (or a distro backport), including the follow-up commits that fixed regressions introduced by the initial bounds fix.
- **Defense in depth:** prefer virtio paravirtualized devices and trim the emulated device set in the machine type so fewer MSI-X-backed MMIO regions are exposed to the guest.
- **Confinement:** run QEMU sandboxed (`-sandbox on` seccomp, unprivileged uid, SELinux/sVirt) to contain an aborted device model.
- **Build hardening:** ship QEMU with distro hardening (`_FORTIFY_SOURCE`, stack protector, RELRO, PIE/ASLR).
- **Operational:** treat a guest-triggered host QEMU crash as a security event.

## References

- [CVE-2020-13754 — NVD](https://nvd.nist.gov/vuln/detail/CVE-2020-13754)
- [Red Hat Bugzilla 1842363 — CVE-2020-13754 msix OOB access during mmio operations](https://bugzilla.redhat.com/show_bug.cgi?id=1842363)
- [Debian LTS DLA-2288-1 — qemu security update](https://lists.debian.org/debian-lts-announce/2020/07/msg00020.html)
- [Ubuntu CVE-2020-13754](https://ubuntu.com/security/CVE-2020-13754)
