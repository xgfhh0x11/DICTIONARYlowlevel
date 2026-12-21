# QEMU vmxnet3 integer overflow (CVE-2021-20203)

> A privileged guest could program the vmxnet3 NIC with invalid ring sizes or MTU during device activation; the unvalidated values overflowed in QEMU's ring/buffer math, crashing the QEMU process — a guest-to-host denial of service.

## Mechanism

!!! note "Why the boundary breaks"
    QEMU emulates the VMware vmxnet3 NIC (`hw/net/vmxnet3.c`) in the host
    process. When the guest driver activates the device, QEMU reads the
    descriptor of the device configuration from guest memory — including
    transmit/receive ring sizes, completion-ring sizes, and the MTU — and uses
    those values to size internal rings and per-packet buffers. The flaw: those
    guest-controlled fields were **used without validating them against the
    device's defined minimum/maximum bounds**. An out-of-range ring size or MTU
    fed into the subsequent size/offset arithmetic (element count times element
    size, MTU-derived buffer lengths) **overflows** or produces a degenerate
    value, which then drives allocations and indexing into an inconsistent state.
    This is an *integer-overflow / missing-input-validation* bug (CWE-190): the
    violated invariant is that **every guest-supplied geometry value used in host
    allocation or indexing arithmetic must be range-checked before use**. The
    realized impact is a QEMU abort / crash (DoS); without the bounds check the
    same unvalidated geometry is the kind of primitive that can escalate toward
    out-of-bounds access. The underlying class is shared with
    [../primitive/integer-overflow-wraparound.md](../primitive/integer-overflow-wraparound.md)
    and its escalation path
    [../primitive/integer-overflow-to-buffer-overflow.md](../primitive/integer-overflow-to-buffer-overflow.md).

## Walkthrough

Conceptual reconstruction from the public qemu-devel patch posting and advisory;
logical steps only.

1. A privileged guest driver writes a vmxnet3 device configuration containing
   **out-of-range** ring sizes (TX/RX, and their completion rings) and/or an
   invalid MTU, then triggers device activation.
2. In `vmxnet3_activate_device`, QEMU consumes those values without clamping. The
   ring/buffer arithmetic overflows or yields a nonsensical geometry.
3. The inconsistent geometry leads QEMU to abort (assertion / fault) — the host
   QEMU process crashes, taking down the VM: denial of service.

??? example "Validation added by the fix"
    The patch asserts the MTU bound and clamps each ring size to its maximum
    during activation:

    ```c
    assert(VMXNET3_MIN_MTU <= s->mtu && s->mtu < VMXNET3_MAX_MTU);

    if (size > VMXNET3_TX_RING_MAX_SIZE) { size = VMXNET3_TX_RING_MAX_SIZE; }
    if (size > VMXNET3_RX_RING_MAX_SIZE) { size = VMXNET3_RX_RING_MAX_SIZE; }
    /* ... same clamp for the TX/RX completion rings ... */
    ```

    > "An integer overflow issue was found in the vmxnet3 NIC emulator ... It may
    > occur if a guest was to supply invalid values for rx/tx queue size or other
    > NIC parameters. A privileged guest user may use this flaw to crash the QEMU
    > process on the host." — NVD CVE-2021-20203

## Detection

- **QEMU crash on NIC bring-up:** A QEMU abort/SIGABRT or assertion failure that
  coincides with a guest activating its vmxnet3 interface is the primary signal;
  core dumps point into `vmxnet3_activate_device`/ring setup.
- **Sanitizer builds:** UBSan flags the overflowing multiplication on a debug
  QEMU; ASan may flag downstream OOB if reached.
- **Telemetry:** Guest-programmed ring sizes or MTU outside documented vmxnet3
  limits are anomalous and can be logged by device-model tracing.

## Mitigation

- **Patch:** Apply the upstream fix ("net: vmxnet3: validate configuration values
  during activate") merged after v5.2.0 and shipped in vendor errata
  (e.g. Debian DLA-2623-1) that asserts the MTU bound and clamps ring sizes.
- **Reduce attack surface:** Prefer paravirtual virtio-net over the vmxnet3
  compatibility model for untrusted guests that do not require it.
- **Resource/crash containment:** Run QEMU under `-sandbox on` and svirt; use
  per-VM cgroups and supervisor restart policies so a crash is contained to the
  offending guest.
- **Hardening:** Build QEMU with UBSan in CI to catch geometry-overflow math in
  device activation paths.

## References

- [NVD — CVE-2021-20203](https://nvd.nist.gov/vuln/detail/CVE-2021-20203)
- [QEMU patch — "net: vmxnet3: validate configuration values during activate (CVE-2021-20203)"](https://lists.gnu.org/archive/html/qemu-devel/2021-01/msg07935.html)
- [QEMU Launchpad bug #1913873](https://bugs.launchpad.net/qemu/+bug/1913873)
- [Debian DLA-2623-1 qemu security update](https://lists.debian.org/debian-lts-announce/2021/04/msg00009.html)
