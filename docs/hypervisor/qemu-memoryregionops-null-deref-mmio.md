# QEMU MemoryRegionOps NULL deref MMIO (CVE-2020-15469)

> Some emulated MemoryRegionOps registered I/O regions without read or write callbacks; a guest MMIO access to such a region dereferences a NULL handler and crashes QEMU (guest-to-host DoS).

## Mechanism

!!! note "Bug class: dispatch through an unpopulated callback table"
    QEMU routes guest memory-mapped I/O through `MemoryRegion` objects whose
    behaviour is defined by a `MemoryRegionOps` structure — chiefly its `.read`
    and `.write` function pointers. The MMIO dispatch layer, on a guest access,
    looks up the target region and calls the appropriate `ops->read()` /
    `ops->write()` callback.

    The **invariant the dispatcher assumed** is that any region registered with
    `memory_region_init_io()` supplies usable read *and* write handlers. In
    QEMU 4.2.0 several `MemoryRegionOps` instances across various devices/host
    bridges (PCI host controllers, PCIe MSI, VFIO, and others) were declared
    with one or both callbacks missing (NULL). When a guest performs an MMIO
    read or write that lands in such a region, the dispatcher invokes a NULL
    function pointer (or dereferences a NULL ops slot), faulting the host
    process.

    A related manifestation appears when a memory-region cache is initialized
    for a region lacking proper handlers, which could also lead to an
    out-of-bounds write against the MSI-X table during MMIO. The boundary is
    crossed because **a perfectly legal guest MMIO access reaches a host code
    path that was never wired up**, turning ordinary device access into a host
    crash.

## Walkthrough

Conceptual reproduction based on the public advisory.

1. The guest identifies a device/region whose `MemoryRegionOps` lacks a `.read`
   or `.write` handler (these were enumerable from the affected 4.2.0 sources).

2. The guest issues an MMIO read or write to that region's BAR/aperture.

??? example "Conceptual dispatch (logical fragments, not an exploit)"
    ```text
    # Emulator side (paraphrased):
    static const MemoryRegionOps some_ops = {
        /* .read  = ...   <-- missing in the vulnerable code */
        /* .write = ...   <-- or this one missing */
        .endianness = DEVICE_NATIVE_ENDIAN,
    };

    # On a guest MMIO access the dispatcher does, roughly:
    mr->ops->write(mr->opaque, addr, val, size);   # ops->write == NULL -> fault
    ```

3. The dispatcher calls through the NULL pointer; QEMU receives SIGSEGV and the
   guest (and any co-tenants on that QEMU) loses its hypervisor process.

!!! warning "Whole class, not a single device"
    The fix touched *multiple* `MemoryRegionOps` definitions. The takeaway is a
    pattern: any `memory_region_init_io()` registration must provide handlers
    (or the framework must reject/stub absent ones), not a one-off device bug.

The remediation added the missing read/write callback methods to the affected
`MemoryRegionOps` structures so every reachable MMIO region has a valid handler
(and dispatch no longer assumes non-NULL ops without checking).

## Detection

!!! note "Host and telemetry signals"
    - **Crash signature:** QEMU SIGSEGV with the faulting instruction at a NULL
      / near-NULL call target inside the memory dispatch path
      (`memory_region_dispatch_read/write` -> indirect call), correlated to a
      guest MMIO access.
    - **ASAN/debug builds:** NULL-pointer-call or NULL read/write reported at
      the `ops->read`/`ops->write` invocation; in the MSI-X cache variant, an
      out-of-bounds write against the MSI-X table region.
    - **Anomaly:** a guest probing/poking BARs of host-bridge / MSI-X / VFIO
      regions in ways a normal driver would not.
    - **Fleet pattern:** repeated single-tenant QEMU crashes on MMIO access are
      a strong indicator of an unhandled-region dispatch bug.

## Mitigation

!!! note "Remediation"
    - **Patch:** upgrade to a QEMU release that adds the missing
      `MemoryRegionOps` callbacks (fixed upstream in the 5.0.x line; distro
      backports shipped by Debian LTS, Oracle, Ubuntu, etc.).
    - **Reduce attack surface:** present only the devices a guest needs; fewer
      emulated MMIO regions means fewer reachable `ops` tables.
    - **Defense in depth:** run QEMU under `-sandbox on` (seccomp) and
      SELinux/AppArmor `svirt` so a crash is confined and attributable.
    - **Engineering practice:** treat any `memory_region_init_io()` with a NULL
      `.read`/`.write` as a defect in review/static analysis — provide explicit
      handlers (even ones that log/ignore) rather than leaving them unset.

## References

- [Red Hat Bugzilla — CVE-2020-15469 (MMIO ops null pointer dereference)](https://bugzilla.redhat.com/show_bug.cgi?id=CVE-2020-15469)
- [Debian LTS DLA-2560-1 — qemu security update](https://lists.debian.org/debian-lts-announce/2021/02/msg00024.html)
- [OSV CVE-2020-15469](https://api.osv.dev/v1/vulns/CVE-2020-15469)
- [Related primitive: null-pointer-dereference](../primitive/null-pointer-dereference.md)
- [Related: QEMU device emulation MMIO/PIO callback memory corruption](qemu-device-emulation-mmio-pio-callback-memory-corruption.md)
- [Related: QEMU floppy FDC NULL pointer deref (CVE-2021-20196)](qemu-floppy-fdc-null-pointer-deref.md)
