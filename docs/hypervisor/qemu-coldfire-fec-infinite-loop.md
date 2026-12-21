# QEMU ColdFire FEC infinite loop (CVE-2016-9776)

> Programming the ColdFire Fast Ethernet Controller's receive-buffer size register to zero makes QEMU's `mcf_fec_receive` loop forever, spinning the host CPU — a guest-to-host denial of service.

## Mechanism

!!! note "Why the boundary breaks"
    QEMU emulates the ColdFire FEC NIC (`hw/net/mcf_fec`) in the host process.
    Incoming frames are written into guest-provided buffers whose size is taken
    from the **EMRBR** (receive buffer size) register. The model copies the
    packet in chunks bounded by the per-buffer size, advancing through buffer
    descriptors until the frame is consumed. The flaw: EMRBR can be programmed
    to **zero** without validation, so each loop iteration makes **no forward
    progress** (a zero-length buffer), and the receive loop never reaches its
    exit condition. This is a *loop with an unreachable exit condition*
    (CWE-835): unlike a memory-corruption bug, nothing is overwritten — instead
    the host vCPU/QEMU thread is pinned at 100%. The violated invariant is that
    **a guest-controlled length used to bound a host copy loop must be forced
    non-zero (or the loop must guarantee progress)** so emulation always
    terminates. Impact: a privileged guest crashes/hangs the QEMU process.
    See [../primitive/race-condition.md](../primitive/race-condition.md) for the
    related class of liveness/timing device-model faults.

## Walkthrough

Conceptual reconstruction from the public QEMU patch posting and Bugzilla;
logical steps only.

1. A privileged guest driver programs the FEC's MMIO registers, writing
   **`EMRBR = 0`** (the receive buffer size).
2. The guest causes a frame to be received. In `mcf_fec_receive`, the copy loop
   uses the zero buffer size as its per-iteration bound, so it consumes no bytes
   and never satisfies its termination test.
3. The host QEMU thread spins indefinitely processing the same receive with no
   progress — host CPU exhaustion / denial of service.

??? example "Root cause and fix fragment"
    Vulnerable register write accepted a zero value:

    ```c
    case 0x188:               /* EMRBR */
        s->emrbr = value & 0x7f0;   /* may become 0 */
        break;
    ```

    The fix forces a sane non-zero buffer size:

    ```c
    s->emrbr = value > 0 ? value & 0x7F0 : 0x7F0;
    ```

    > "QEMU ... built with the ColdFire Fast Ethernet Controller emulator
    > support is vulnerable to an infinite loop ... while receiving packets in
    > 'mcf_fec_receive'." — NVD CVE-2016-9776

## Detection

- **Host CPU spin:** A QEMU/vCPU thread pegged at 100% with no I/O progress,
  correlated with the guest exercising the ColdFire FEC NIC, is the primary
  signal (`top`/`perf`, hung-task watchdogs).
- **Stack inspection:** Attaching a debugger shows the host thread looping in
  the `mcf_fec_receive` receive path.
- **Telemetry:** Guest writes setting the FEC receive-buffer size register to
  zero are anomalous and can be surfaced by device-model logging.

## Mitigation

- **Patch:** Apply the upstream QEMU fix (posted on qemu-devel, Nov 2016) that
  clamps EMRBR to a non-zero value so the receive loop always makes progress.
- **Reduce attack surface:** The ColdFire FEC is a niche m68k/ColdFire machine
  device — do not emulate it for untrusted guests that have no need of it.
- **Sandboxing:** Run QEMU under seccomp (`-sandbox on`) and svirt confinement;
  while these do not stop a CPU-spin DoS, cgroup CPU quotas on the QEMU process
  cap the host impact of a runaway emulation thread.

## References

- [NVD — CVE-2016-9776](https://nvd.nist.gov/vuln/detail/CVE-2016-9776)
- [Red Hat Bugzilla #1400829](https://bugzilla.redhat.com/show_bug.cgi?id=1400829)
- [QEMU patch posting (qemu-devel, 2016-11)](https://lists.gnu.org/archive/html/qemu-devel/2016-11/msg05324.html)
- [oss-security disclosure (2016-12-02)](http://www.openwall.com/lists/oss-security/2016/12/02/3)
