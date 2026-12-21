# VMware EHCI USB heap overflow race (CVE-2020-3966)

> A race condition in the VMware USB 2.0 (EHCI) controller emulation lets a guest mutate transfer-descriptor state between validation and use, producing a host heap overflow and guest-to-host code execution.

## Mechanism

!!! note "Bug class: TOCTOU race over shared guest memory feeding a heap copy"
    The VMware EHCI emulation processes a guest-authored schedule of Queue Heads
    (QH) and Queue Element Transfer Descriptors (qTD) that live in **guest
    physical memory** — memory the guest can keep writing to while the host
    emulator reads it. When the emulator validates a size or buffer field in one
    read and then re-reads (or relies on) that same field at copy time, a second
    guest thread (or vCPU) can change the value in the window between the two
    accesses.

    This is a classic **time-of-check / time-of-use (TOCTOU) double-fetch** over
    shared memory. The host validates a length that fits its buffer, but by the
    time the copy executes the guest has enlarged it, so the copy runs past the
    allocation — a heap overflow whose root cause is *non-atomic reads of
    mutable guest-controlled fields* rather than a single missing bounds check.

    The boundary is crossed because the emulator implicitly assumes guest
    descriptor memory is stable for the duration of a transfer. It is not: any
    field the host fetches twice must be snapshotted once and validated against
    the snapshot, otherwise the validated value and the used value differ.

## Walkthrough

High-level reconstruction from VMSA-2020-0015 / ZDI material. No offsets or
exploit code.

1. The guest sets up an EHCI transfer schedule (QH + qTD) in guest physical
   memory and points the controller at it.
2. One guest execution context (vCPU/thread) repeatedly toggles the transfer
   length field of a qTD between a small, "valid" value and a large value.
3. Another action rings the controller so the host emulator validates the
   descriptor while it shows the small length.
4. The racing writer flips the length to the large value before the host
   performs the data copy; the copy now overruns the host heap buffer.

??? example "Conceptual race window (illustrative)"
    ```text
    host:  len = read(qTD.total_bytes)   // time-of-check: small, passes
           ...                            // <-- guest flips field here
           copy(dst, src, read(qTD.total_bytes))  // time-of-use: large -> OOB
    ```
    Only the double-read of a guest-mutable field is load-bearing; concrete
    sizes and offsets are intentionally omitted.

!!! warning
    Winning this race is probabilistic and "additional conditions beyond the
    attacker's control" are required (per VMware), but repeated attempts across
    many transfers make it practically reachable.

## Detection

- **VMX crashes / core dumps**: intermittent, hard-to-reproduce `vmx` panics in
  `vmware.log` (Backtrace/CoreDump/MonitorPanic) that correlate with bursts of
  guest USB activity are a signature of a won race overflowing the heap.
- **ESXi vmkernel logs**: sporadic userworld (`vmx`) terminations or ZDUMPs for
  a VM, often clustered rather than single-shot because the attacker retries.
- **Behavioral signal**: a guest issuing a high rate of EHCI controller
  ring/reset operations or rapidly rewriting USB descriptor memory (multiple
  vCPUs touching the same qTD region) is anomalous.
- **EDR / host telemetry**: recurring per-VM `vmx` restarts and new core dump
  files under the VM directory.

## Mitigation

- **Patch** to the fixed builds from VMSA-2020-0015:
  - ESXi 6.5: `ESXi650-202005401-SG`
  - ESXi 6.7: `ESXi670-202004101-SG`
  - ESXi 7.0: `ESXi_7.0.0-1.20.16321839`
  - Workstation 15.x: **15.5.2**
  - Fusion 11.x: **11.5.2**
- **Reduce attack surface**: remove unused virtual USB/EHCI controllers from VM
  configurations so the racing code path is never exposed to the guest.
- **OS/compiler defense**: the durable fix class is to snapshot guest-supplied
  size fields exactly once and validate the snapshot before use (single-fetch),
  combined with heap hardening in the VMX userworld.

## References

- [VMSA-2020-0015 (VMware/Broadcom advisory)](https://support.broadcom.com/web/ecx/support-content-notification/-/external/content/SecurityAdvisories/0/23581)
- [VMSA-2020-0015 (vmware.com mirror)](https://www.vmware.com/security/advisories/VMSA-2020-0015.1.html)
- [NVD: CVE-2020-3966](https://nvd.nist.gov/vuln/detail/CVE-2020-3966)
