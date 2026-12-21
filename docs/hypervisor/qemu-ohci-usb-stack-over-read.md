# QEMU OHCI USB stack over-read (CVE-2020-25624)

> QEMU's OHCI USB controller read isochronous transfer-descriptor fields supplied by the guest driver without bounding them, indexing a fixed-size on-stack array out of range — a stack-based buffer over-read that can crash the host QEMU process.

## Mechanism

!!! note "Isolation invariant: guest-supplied descriptor indices must be bounded before indexing host arrays"
    OHCI processes USB work from descriptors that live in guest memory. For isochronous transfers the controller computes a `relative_frame_number` from guest-controlled fields and uses it to index a fixed-size `offset[]` array inside the isochronous transfer descriptor that QEMU reads onto the **host stack**. The invariant: any index derived from guest data must be validated against the array's bounds before it is used.

    In the vulnerable code (`ohci_service_iso_td()` in `hw/usb/hcd-ohci.c`), the frame index and the derived transfer length were not fully clamped. A crafted descriptor could make the controller read `iso_td.offset[relative_frame_number + 1]` (and compute a `len`) past the end of the on-stack structure, reading adjacent host stack memory. Because the OHCI model runs in the **host** QEMU process, this is a host-side stack over-read (CWE-125) — an information/stability boundary crossing rather than guest RAM access. See ../primitive/information-leak-memory-disclosure.md and ../primitive/out-of-bounds-write.md for the read/write primitive framing.

## Walkthrough

Disclosed and patched as CVE-2020-25624 (`hw/usb/hcd-ohci.c`, QEMU 5.0.0; fixed for 5.2.0). The fix adds bounds checks on the frame index and transfer length. The path below is conceptual, from the public patch thread.

1. The guest drives the emulated OHCI controller and queues an isochronous transfer descriptor with crafted frame-count / offset fields.

2. Frame processing (`ohci_frame_boundary` → `ohci_service_ed_list` → `ohci_service_iso_td`) computes `relative_frame_number` from the guest fields and uses it to index the descriptor's `offset[]` array and derive a buffer `len`.

    ??? example "Conceptual shape (not a working exploit)"
        ```
        ohci_frame_boundary()
          -> ohci_service_ed_list()
               -> ohci_service_iso_td()
                    # relative_frame_number from guest fields, under-checked
                    -> read iso_td.offset[relative_frame_number + 1]   # OOB on stack
                    -> derive len (uncapped) -> over-read into usb_buf
        ```

3. The unchecked index/length reads past the on-stack descriptor (and over-long copies into `usb_buf`). QEMU faults or mishandles the bogus data, crashing the process (DoS). The patch adds checks that `relative_frame_number < frame_count`, validates `start_addr`/`end_addr` ordering, and caps `len` to `sizeof(ohci->usb_buf)`.

!!! warning "Historical / patched"
    For authorized defensive research and regression testing only. The fragment shows the *missing-bounds-check shape*, not a weaponized chain. Do not run untrusted guests against unpatched QEMU.

## Detection

- **Crash signature:** a QEMU SIGSEGV/abort with a backtrace through `ohci_service_iso_td` / `ohci_service_ed_list` / `ohci_frame_boundary` is the canonical fingerprint.
- **ASAN/stack-protector builds:** a sanitizer QEMU build reports a `stack-buffer-overflow READ` rooted in OHCI ISO TD processing; a stack-protector build may abort with `*** stack smashing detected ***` on the over-copy variant.
- **Telemetry:** a guest queuing OHCI isochronous descriptors with out-of-range frame counts/offsets is anomalous and observable via USB/qtest tracing (`trace_usb_ohci_*`).
- **Fuzzing:** USB-HCD device fuzzing that mutates OHCI descriptor fields reproduces this class. See ../hypervisor/hypercall-fuzzing.md and related USB entries ../hypervisor/qemu-usb-usb-process-one-out-of-bounds-r-w-vm-escape.md.

## Mitigation

- **Patch:** update to QEMU 5.2.0 or later (or a distro backport) carrying the OHCI length/frame-number bounds checks.
- **Defense in depth:** do not expose an emulated OHCI controller to untrusted guests when it is not needed; prefer XHCI/virtio or omit USB entirely in the machine type.
- **Confinement:** run QEMU sandboxed (`-sandbox on` seccomp, unprivileged uid, SELinux/sVirt) to contain an aborted device model.
- **Build hardening:** ship QEMU with stack protector and `_FORTIFY_SOURCE` so an over-read/over-copy is more likely to abort cleanly than leak silently.
- **Operational:** treat a guest-triggered host QEMU crash as a security event.

## References

- [CVE-2020-25624 — NVD](https://nvd.nist.gov/vuln/detail/CVE-2020-25624)
- [qemu-devel: OHCI check len and frame_number patch (CVE-2020-25624)](https://lists.nongnu.org/archive/html/qemu-devel/2020-09/msg05492.html)
- [oss-security / Arch ASA-202012-26 — qemu multiple issues](https://www.linuxcompatible.org/story/asa20201226-qemu-multiple-issues/)
- [Snyk — CVE-2020-25624 Out-of-bounds Read](https://security.snyk.io/vuln/SNYK-SLES152-QEMUIPXE-2682464)
