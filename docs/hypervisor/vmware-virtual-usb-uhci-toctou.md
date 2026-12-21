# VMware virtual USB UHCI TOCTOU (CVE-2019-5519)

> A time-of-check/time-of-use race in VMware's emulated USB 1.1 UHCI controller lets a guest mutate a descriptor field between validation and use, corrupting host VMX memory for guest-to-host code execution.

## Mechanism

!!! note "Bug class: TOCTOU double-fetch over shared guest UHCI schedule memory"
    The virtual USB 1.1 UHCI controller is emulated in the **host** VMX userworld,
    but the transfer schedule it processes — the frame list, Queue Heads, and
    Transfer Descriptors — lives in **guest physical memory**. That memory stays
    writable by the guest while the host emulator reads it. When the host reads a
    field (length, pointer, status) to validate it, and then re-reads the same
    field at the moment of use, a second guest vCPU/thread can change the value in
    the window between the two reads.

    The boundary is crossed because the emulator implicitly assumes the
    guest-authored descriptor is **stable for the duration of a transfer**. It is
    not. The host validates a value that fits its buffer (time of check), then the
    guest enlarges or repoints it before the host acts on it (time of use), so the
    operation runs with a value that was never validated — an out-of-bounds copy
    or a stale-pointer dereference in host memory.

    The invariant being violated is that *any guest-supplied field used after a
    check must be snapshotted once and only the snapshot validated and used*. The
    root cause is the **non-atomic double-fetch** of mutable guest memory, not a
    single missing bounds check — which distinguishes this from the plain OOB bug
    (CVE-2019-5518) in the same controller.

## Walkthrough

!!! warning
    Historical and **patched** (VMSA-2019-0005, 2019). Conceptual reconstruction
    from the public CVE/advisory only — no offsets, struct layouts, or exploit.

1. The guest enables a virtual USB controller and points UHCI at a schedule in
   guest physical memory.
2. One guest execution context (vCPU/thread) repeatedly toggles a TD field — for
   example a transfer length — between a small "valid" value and a large value.
3. Another guest action rings the controller so the host validates the descriptor
   while it shows the small, in-range value.
4. The racing writer flips the field to the large/repointed value before the host
   performs the data copy or pointer use; the host operation now runs out of
   bounds or on a stale pointer, corrupting host memory.

??? example "Conceptual race window (illustrative only)"
    ```text
    host:  len = read(td.transfer_length)        // time-of-check: small, passes
           ...                                    // <-- guest flips field here
           copy(host_buf, src, read(td.transfer_length))  // time-of-use: large -> OOB
    ```
    Only the double-read of a guest-mutable field is load-bearing; sizes and
    offsets are intentionally omitted.

## Detection

- **VMX crashes / core dumps**: intermittent, hard-to-reproduce `vmware-vmx`
  panics in `vmware.log` (Backtrace/CoreDump/MonitorPanic) correlated with bursts
  of guest USB activity are the signature of a won race.
- **ESXi vmkernel logs**: sporadic `vmx` userworld terminations or ZDUMPs for a
  VM, typically clustered because winning the race requires many retries.
- **Behavioral signal**: a guest issuing a high rate of UHCI ring/reset operations
  while multiple vCPUs rapidly rewrite the same descriptor region in guest memory
  is anomalous.
- **EDR / host telemetry**: recurring per-VM `vmware-vmx` restarts and new core
  dump files under the VM directory.

## Mitigation

- **Patch** to the fixed builds from VMSA-2019-0005:
  - ESXi 6.0 / 6.5 / 6.7: `ESXi600-201903001` / `ESXi650-201903001` /
    `ESXi670-201903001` (builds 13003896 / 13004031 / 13004448).
  - Workstation 14.x: **14.1.7**; 15.x: **15.0.4**.
  - Fusion 10.x: **10.1.6**; 11.x: **11.0.3**.
- **Reduce attack surface (workaround)**: remove the virtual USB 1.1 controller
  from the VM; removing a virtual USB 2.0 controller also removes the USB 1.1
  controller it implicitly added.
- **OS/compiler defense**: the durable fix class is to snapshot each guest-supplied
  descriptor field exactly once into host-private memory, then validate and use
  only that snapshot (single-fetch), eliminating the race window.

## References

- [NVD: CVE-2019-5519](https://nvd.nist.gov/vuln/detail/CVE-2019-5519)
- [Rapid7: VMSA-2019-0005 / CVE-2019-5519 (Workstation)](https://www.rapid7.com/db/vulnerabilities/vmsa-2019-0005-cve-2019-5519-workstation/)
- [Broadcom KB: workaround for CVE-2019-5518 and CVE-2019-5519](https://knowledge.broadcom.com/external/article/318679/vmware-vsphere-esxi-workstation-and-fusi.html)
