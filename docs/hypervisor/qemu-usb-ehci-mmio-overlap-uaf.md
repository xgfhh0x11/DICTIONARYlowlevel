# QEMU USB EHCI MMIO-overlap UAF (CVE-2021-3750)

> The emulated EHCI USB controller does not verify whether a transfer buffer overlaps its own MMIO register region, allowing a DMA-reentrancy use-after-free in the host process.

## Mechanism

!!! note "Why the boundary breaks"
    The EHCI controller model (`hw/usb/hcd-ehci.c`) performs DMA for in-flight
    USB transfers to guest-chosen addresses. The crossed invariant: *a device's
    DMA target memory must be distinct from its own MMIO control registers*.
    Pointing a transfer buffer at the EHCI MMIO range makes an in-flight DMA
    write hit the controller's own registers (e.g. a reset/teardown that frees
    device state), which is then still dereferenced mid-transfer → use-after-free.
    This is part of the broader QEMU DMA-reentrancy bug family.

## Walkthrough

Conceptual, from the public advisory.

1. Guest crafts EHCI transfer descriptors so the data buffer aliases the EHCI
   MMIO range.
2. Guest starts a transfer; the DMA write triggers a reset-like register effect
   that frees controller state.
3. The transfer code continues to dereference the freed state → UAF (host DoS,
   potential RCE).

## Detection

- **Host-side:** QEMU crash during guest USB activity; ASan flags the UAF in the
  EHCI transfer path.
- **Behavioral:** Guest USB transfer buffers that point into device MMIO ranges
  are anomalous.

## Mitigation

- **Patch:** Fixed in QEMU 7.0.0 via the general DMA-reentrancy guard (per-device
  `engaged_in_io` flag that returns `MEMTX_ACCESS_ERROR` on reentrant access).
  The original fix was later found incomplete, tracked as CVE-2023-2680 —
  keep QEMU current.
- **Configuration workaround:** Avoid exposing EHCI USB to untrusted guests when
  not required.

## References

- [Red Hat Bugzilla 1999073 — CVE-2021-3750](https://bugzilla.redhat.com/show_bug.cgi?id=1999073)
- [Oracle Linux — CVE-2021-3750](https://linux.oracle.com/cve/CVE-2021-3750.html)
