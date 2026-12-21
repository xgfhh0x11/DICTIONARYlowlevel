# QEMU xHCI TRB-ring infinite loop (CVE-2020-14394)

> A guest-crafted USB transfer ring whose length computation never terminates makes QEMU's xHCI emulation spin forever, pinning the host CPU — a guest-to-host denial of service.

## Mechanism

!!! note "Why the boundary breaks"
    QEMU emulates the USB 3.0 xHCI host controller (`hw/usb/hcd-xhci`) inside
    the host process. The controller schedules work via **Transfer Request
    Blocks (TRBs)** organized into rings: contiguous TRB segments stitched
    together by **Link TRBs** that point to the next segment. Before processing
    a transfer, QEMU walks the ring to compute its **chain length**, following
    Link TRBs from one segment to the next until it reaches the end.

    The flaw is that the ring layout — segment pointers and Link TRBs — is
    **fully guest-controlled**, and the length-counting walk had no bound on how
    far it would traverse. A privileged guest can build a ring whose Link TRBs
    form a **cycle** (or an effectively endless chain) so the walk never reaches
    a terminating descriptor. This is a *loop with an unreachable exit
    condition* (CWE-835): nothing is overwritten, but the host vCPU/QEMU thread
    counting the ring spins indefinitely. The violated invariant is that **a
    traversal driven by guest-supplied pointers must be bounded** — by a hard
    iteration cap or by detecting revisited segments — so emulation always
    terminates. Impact: a privileged guest hangs the QEMU process. This is the
    same liveness fault class as
    [qemu-lsi53c895a-scsi-infinite-loop.md](qemu-lsi53c895a-scsi-infinite-loop.md)
    and [qemu-coldfire-fec-infinite-loop.md](qemu-coldfire-fec-infinite-loop.md).

## Walkthrough

Conceptual reconstruction from the public NVD entry, Red Hat Bugzilla, and the
QEMU GitLab issue; logical steps only.

1. A privileged guest driver programs the xHCI controller and lays out a
   **TRB ring** in guest memory, using Link TRBs to chain segments.
2. The guest makes the Link TRBs reference each other so the chain **loops back**
   instead of terminating, or otherwise never reaches an end-of-ring marker.
3. The guest rings the doorbell. QEMU's `xhci_ring_chain_length()` (in
   `hw/usb/hcd-xhci.c`) walks the ring to count TRBs, following the guest's
   Link TRBs.
4. Because the walk's exit depends solely on guest-controlled pointers, it never
   terminates — the host QEMU thread spins at 100% with no progress (DoS).

??? example "Root cause and fix shape (illustrative)"
    The length walk followed Link TRBs without a cap:

    ```c
    /* count TRBs by following the guest's ring; loop exit depends on
       guest-controlled Link TRBs -> can be made non-terminating */
    while (TRB_TYPE(trb) == TR_LINK) {
        ring->dequeue = xhci_ring_link(...);   /* guest pointer */
        /* ... no bound on iterations / no cycle detection ... */
    }
    ```

    The fix bounds the traversal so a malicious ring cannot loop forever
    (capping the number of segments/iterations the length walk will follow).

    > "An infinite loop flaw was found in the USB xHCI controller emulation of
    > QEMU ... while computing the length of the Transfer Request Block (TRB)
    > Ring. This flaw allows a privileged guest user to hang the QEMU process on
    > the host, resulting in a denial of service." — NVD CVE-2020-14394

## Detection

- **Host CPU spin:** A QEMU/vCPU thread pegged at 100% with no I/O progress,
  correlated with the guest using the emulated xHCI (USB 3.0) controller, is the
  primary signal (`top`/`perf`, hung-task watchdogs).
- **Stack inspection:** Attaching a debugger shows the host thread looping in
  the xHCI ring-walk / `xhci_ring_chain_length` path.
- **Telemetry:** Guest activity that programs xHCI rings followed by an
  immediate, sustained host-thread hang is anomalous and can be surfaced by
  device-model logging and per-vCPU CPU accounting.

## Mitigation

- **Patch:** Apply the upstream QEMU fix (tracked in QEMU GitLab issue #646 and
  Red Hat Bugzilla #1908004) that bounds the TRB-ring length traversal so a
  guest-crafted ring cannot loop indefinitely.
- **Reduce attack surface:** Only attach the xHCI controller for guests that
  need USB 3.0; prefer the minimal USB topology required, and avoid exposing
  emulated controllers to untrusted guests unnecessarily.
- **Cap host impact:** Run QEMU under seccomp (`-sandbox on`) and svirt
  confinement; apply cgroup CPU quotas to the QEMU process so a runaway
  emulation thread cannot starve the rest of the host even before patching.

## References

- [NVD — CVE-2020-14394](https://nvd.nist.gov/vuln/detail/CVE-2020-14394)
- [Red Hat Bugzilla #1908004 (CVE-2020-14394)](https://bugzilla.redhat.com/show_bug.cgi?id=1908004)
- [QEMU GitLab issue #646](https://gitlab.com/qemu-project/qemu/-/issues/646)
