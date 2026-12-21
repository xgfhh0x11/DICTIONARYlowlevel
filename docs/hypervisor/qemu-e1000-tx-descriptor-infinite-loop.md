# QEMU e1000 TX-descriptor infinite loop (CVE-2021-20257)

> Malformed e1000 transmit descriptors with invalid field values trigger an arithmetic underflow in QEMU's `process_tx_desc`, looping forever and exhausting host CPU — a guest-to-host denial of service.

## Mechanism

!!! note "Why the boundary breaks"
    QEMU emulates the Intel e1000 NIC (`hw/net/e1000`) in the host process. When
    the guest transmits, `process_tx_desc` walks the TX descriptor ring,
    accumulating segment data and tracking offsets against a maximum-segment
    header length (`msh`). The flaw arises when a driver **chains data
    descriptors with legacy descriptors** and initializes descriptor fields with
    invalid values: a byte-count computation can **underflow**, so the size
    bookkeeping never advances past the expected boundary and the processing
    logic fails to terminate. This is a *loop with an unreachable exit
    condition* (CWE-835), not memory corruption: nothing is overwritten, but the
    QEMU/vCPU thread spins at 100%, exhausting host CPU. The violated invariant
    is that **guest-supplied descriptor fields must be validated before they
    feed loop-termination arithmetic**, so emulation of any descriptor stream
    always halts. Impact is denial of service against host availability.

## Walkthrough

Conceptual reconstruction from the public CVE/Bugzilla and the upstream fix
commit; logical steps only.

1. The host runs a guest with an emulated `e1000` NIC.
2. A privileged guest actor programs the TX descriptor ring with a malformed
   combination — chaining data descriptors with a legacy descriptor and setting
   descriptor fields to **invalid values** that make the size accounting
   underflow.
3. In `process_tx_desc`, the underflowed size never satisfies the termination
   condition, so the host repeats processing indefinitely — host CPU spin /
   denial of service.

??? example "Root cause and fix logic"
    The upstream fix adds an early bail-out before the underflow-prone
    arithmetic, terminating processing of the malformed descriptor:

    ```c
    if (tp->size >= msh) {
        goto eop;   /* fail early instead of underflowing */
    }
    ```

    > "An infinite loop flaw was found in the e1000 NIC emulator of the QEMU.
    > This issue occurs while processing transmits (tx) descriptors in
    > process_tx_desc if various descriptor fields are initialized with invalid
    > values." — NVD CVE-2021-20257

## Detection

- **Host CPU spin:** A QEMU/vCPU thread pinned at 100% with no network progress,
  correlated with guest e1000 TX activity, is the key indicator
  (`top`, `perf top`, hung-task / soft-lockup style watchdogs).
- **Stack inspection:** A debugger shows the host thread looping inside
  `process_tx_desc` / `start_xmit`.
- **Telemetry:** Guests programming TX rings that chain data and legacy
  descriptors with inconsistent length fields are anomalous and can be logged by
  an instrumented device model.

## Mitigation

- **Patch:** Apply the upstream QEMU fix
  (commit `3de46e6fc489c52c9431a8a832ad8170a7569bd8`), which checks
  `tp->size >= msh` and fails early, preventing the underflow-driven loop.
  Resolved in QEMU 6.2.0 and later.
- **Configuration workaround:** Where feasible, prefer `virtio-net` over the
  emulated `e1000` device for untrusted guests; it does not have this code path.
- **Sandboxing / containment:** Run QEMU under seccomp (`-sandbox on`) and svirt
  confinement; apply cgroup CPU quotas to the QEMU process so a runaway emulation
  thread cannot starve the rest of the host.

## References

- [NVD — CVE-2021-20257](https://nvd.nist.gov/vuln/detail/CVE-2021-20257)
- [Red Hat Bugzilla #1930087](https://bugzilla.redhat.com/show_bug.cgi?id=1930087)
- [Upstream QEMU fix commit 3de46e6f](https://gitlab.com/qemu-project/qemu/-/commit/3de46e6fc489c52c9431a8a832ad8170a7569bd8)
