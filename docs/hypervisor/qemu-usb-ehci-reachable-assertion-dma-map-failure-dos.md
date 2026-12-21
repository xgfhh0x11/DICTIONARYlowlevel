# QEMU USB EHCI reachable assertion / DMA map failure DoS

> An unchecked DMA-map failure in QEMU's EHCI USB controller emulation lets a guest drive a USB packet into a state where the later `usb_packet_unmap()` hits a reachable assertion, aborting the host QEMU process (CVE-2020-25723).

## Mechanism

!!! note "Isolation invariant: a failed DMA map must abort the transfer, not the host"
    To emulate a USB transfer, EHCI maps guest-physical buffers (from the qTD/iTD data pointers the guest programmed) into a host-usable scatter/gather list via `usb_packet_map()`, which calls `dma_memory_map()`. That map can legitimately **fail** — for example when the guest points the transfer at an address range that cannot be mapped (MMIO, an unmappable hole, or an exhausted bounce-buffer/IOMMU window). The invariant the controller must uphold is: *if mapping fails, fail the packet cleanly*.

    The EHCI model did not check the return value of `usb_packet_map()`. Processing continued as though the buffer were mapped, and a later `usb_packet_unmap()` (or the assertion guarding packet state in `hw/usb/hcd-ehci.c`) hit an `assert()` that the guest's malformed transfer had made false. Because `assert()` calls `abort()`, a **guest-controlled** condition deterministically terminates the **host** QEMU process. The boundary crossing is the classic "reachable assertion": guest input reaches a host invariant that was assumed unreachable.

## Walkthrough

Based on the oss-security disclosure and Red Hat Bugzilla 1898579; fixed upstream by checking the `usb_packet_map()` return value.

1. Guest attaches/uses an EHCI-attached USB device (the controller must be present, e.g. `-device usb-ehci`).

2. Guest builds a transfer descriptor (qTD) whose data buffer pointer references guest-physical memory that QEMU **cannot DMA-map** into a host buffer.

3. EHCI's transfer path calls `usb_packet_map()` to translate the buffer; the call fails but its return value is ignored, so the packet proceeds in an inconsistent state.

    ??? example "Conceptual shape of the fix (check the map result)"
        ```c
        /* hw/usb/hcd-ehci.c — illustrative of the upstream fix direction */
        if (usb_packet_map(&p->packet, &p->sgl)) {
            /* DMA map failed: tear down cleanly instead of
               proceeding to a later usb_packet_unmap() assert() */
            qemu_sglist_destroy(&p->sgl);
            return -1;
        }
        ```

4. On the unpatched model, the transfer reaches `usb_packet_unmap()` / the packet-state assertion, which evaluates false and triggers `abort()`.

5. Observable result: QEMU prints an assertion message naming `hw/usb/hcd-ehci.c` and the QEMU process exits — a host denial of service from inside the guest.

!!! warning "Historical / patched"
    Low-severity DoS (no host code execution), disclosed and fixed. Use only on patched/lab systems for authorized defensive testing.

## Detection

- **Crash signature:** QEMU aborting with an assertion failure referencing `usb_packet_unmap` / `hw/usb/hcd-ehci.c` is the direct fingerprint.
- **Core/abort monitoring:** treat `SIGABRT` from QEMU as a security event; an `assert()`-driven exit triggered by guest USB activity is anomalous.
- **Fuzzing:** USB-controller fuzzing that mutates qTD/iTD buffer pointers toward unmappable ranges reproduces reachable-assertion bugs of this family; see ../hypervisor/snapshot-based-greybox-hypervisor-fuzzing.md.
- **Guest behavior:** a guest repeatedly programming USB transfers whose buffers fall outside normal RAM (toward MMIO/unmapped ranges) is suspicious.

## Mitigation

- **Patch:** update to QEMU 5.2.0 or later (fix commit `2fdb42d840400d58f2e706ecca82c142b97bcbd6`), which checks the `usb_packet_map()` return value and fails the transfer instead of asserting later.
- **Reduce attack surface:** do not expose an EHCI controller to untrusted guests unless USB is required; prefer the minimal/needed controller model.
- **Confinement:** run QEMU under seccomp (`-sandbox on`) and an unprivileged uid with sVirt/SELinux so an aborted process is contained and auto-restarted by management tooling without host impact.
- **Operational:** alert on repeated guest-induced QEMU aborts rather than treating them as transient crashes.

## References

- [oss-security: CVE-2020-25723 assertion failure via usb_packet_unmap() in hw/usb/hcd-ehci.c](https://www.openwall.com/lists/oss-security/2020/12/22/1)
- [Red Hat Bugzilla 1898579 — CVE-2020-25723](https://bugzilla.redhat.com/show_bug.cgi?id=1898579)
- [Ubuntu CVE-2020-25723](https://ubuntu.com/security/CVE-2020-25723)
