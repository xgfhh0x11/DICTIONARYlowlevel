# QEMU e1000e MMIO-address use-after-free (CVE-2020-15859)

> A guest-to-host use-after-free in QEMU's emulated Intel 82574 (e1000e) NIC where a guest points a transmit packet's data address at the e1000e's own MMIO BAR, causing the device's packet-send path to free and reuse emulator state mid-operation.

## Mechanism

!!! note
    A QEMU device model reads packet data out of guest RAM via the
    `address_space_*` DMA helpers. The isolation invariant is that a packet's
    *data address* names ordinary guest memory, not an emulated MMIO region. In
    CVE-2020-15859 the e1000e transmit path (`hw/net/e1000e_core.c`) honored a
    guest-supplied data address that resolved to the **e1000e's own MMIO BAR**.
    When the send routine performed the DMA "read", the access was instead
    dispatched as an **MMIO operation re-entering the e1000e**, which can advance,
    reset, or free the very transmit/descriptor state the outer send frame still
    holds a live pointer to. On return the outer frame dereferences freed
    emulator memory — a **use-after-free** entirely under guest control. Because
    the corrupted object lives in the *host* QEMU process, the bug crosses the
    guest→host boundary: at minimum a host denial of service, potentially more.

This is a concrete instance of the broader QEMU **DMA-reentrancy** bug class —
the same invariant violation seen in
[qemu-e1000e-dma-reentrancy-use-after-free](qemu-e1000e-dma-reentrancy-use-after-free.md)
and [qemu-address-space-map-dma-reentrancy-reentry-into-device](qemu-address-space-map-dma-reentrancy-reentry-into-device.md).

## Walkthrough

Drawn from the public, already-patched advisory (oss-security, Red Hat Bugzilla,
upstream qemu-devel patch). Conceptual reproduction only — no weaponized chain,
heap layout, or offsets.

1. The guest driver brings up the e1000e and constructs a transmit descriptor.
2. Instead of pointing the descriptor's buffer address at normal guest RAM, the
   guest sets the **packet data address to the e1000e's MMIO BAR address**.
3. The device begins sending the packet and issues the DMA access for the buffer.
   Because the target is MMIO, the access is delivered back into the e1000e
   register path — **re-entering** the device while the send routine is mid-flight.
4. The re-entered path mutates/frees descriptor or context state the outer frame
   still references; on return the outer frame uses the freed object → UAF.
5. On a vulnerable build this manifests as a QEMU crash; with grooming a freed
   slot could in principle be reclaimed, escalating beyond a clean crash.

!!! warning
    Historical, patched issue (QEMU 4.2.0 era) documented for the bug class. This
    entry stays at conceptual altitude: no host heap grooming, struct offsets, or
    end-to-end escape is provided.

??? example "Reentrancy-guard concept (closes the class)"
    ```c
    /* before dispatching an I/O access into a device region */
    if (mr->dev && mr->dev->mem_reentrancy_guard.engaged_in_io) {
        return MEMTX_ACCESS_ERROR;   /* reject re-entry, do not recurse */
    }
    /* ... otherwise mark engaged, perform access, then clear ... */
    ```

## Detection

- Host side: QEMU aborts / AddressSanitizer **use-after-free** reports rooted in
  `hw/net/e1000e_core.c` transmit/send code, correlated with guest NIC activity.
- Behavioral: a guest programming a NIC packet buffer address that falls **inside
  device MMIO** (rather than RAM) is anomalous for any legitimate driver and is a
  strong telemetry signal where DMA targets are observable.
- Crash-loop / repeated QEMU restarts tied to one guest are a DoS indicator.

## Mitigation

- Apply the upstream QEMU fix for CVE-2020-15859 (distro backports: Debian DLA,
  Ubuntu, Red Hat, SUSE) and run a build that includes the device
  `mem_reentrancy_guard` reentrancy protection.
- Prefer `virtio-net` over emulated e1000e for untrusted guests to shrink this
  attack surface.
- Defense-in-depth: confine the QEMU process (seccomp, SELinux/sVirt, run as an
  unprivileged user) so a UAF degrades to a contained crash, not host takeover.

## References

- oss-security — CVE-2020-15859 (e1000e use-after-free while sending packets): https://www.openwall.com/lists/oss-security/2020/07/21/3
- Red Hat Bugzilla 1859168 — CVE-2020-15859: https://bugzilla.redhat.com/show_bug.cgi?id=1859168
- NVD — CVE-2020-15859: https://nvd.nist.gov/vuln/detail/CVE-2020-15859
- Debian DLA-2560-1 (qemu security update): https://lists.debian.org/debian-lts-announce/2021/02/msg00024.html
