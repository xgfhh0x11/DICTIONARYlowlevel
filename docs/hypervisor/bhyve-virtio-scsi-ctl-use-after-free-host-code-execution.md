# bhyve virtio_scsi / CTL use-after-free host code execution (CVE-2024-45063)

> A flag mishandled by `ctl_write_buffer` frees a buffer that is still referenced at command completion — a host-kernel use-after-free reachable from a bhyve guest through virtio-scsi (and from the network via iSCSI).

## Mechanism

!!! note "Why the boundary breaks"
    A bhyve `virtio-scsi` device does not emulate SCSI in userspace — it forwards
    guest SCSI commands straight into the FreeBSD **CAM Target Layer (`ctl(4)`)**,
    the same host-kernel SCSI target backend used by the `ctld` iSCSI daemon. The
    function `ctl_write_buffer` (handling the SCSI `WRITE BUFFER` command)
    **incorrectly set a flag**, so a data buffer was freed while a reference to it
    was still live; when the command finished processing, the dangling reference
    was used — a classic **use-after-free (CWE-416)**. Because the vulnerable code
    runs in the **host kernel**, the isolation crossing is direct: a guest issuing
    a SCSI command reaches host-kernel state and can corrupt freed kernel memory,
    leading toward code execution. The crossed invariant: *a completion path must
    not reference a buffer the command path has already released.*

## Walkthrough

Conceptual path from FreeBSD-SA-24:11; illustrative, not a weaponized chain.

1. Host exposes a virtio-scsi device backed by CTL to a guest:

   ```sh
   bhyve -s 0,hostbridge -s 5,virtio-scsi,/dev/cam/ctl ... vm0
   ```

2. The guest issues a SCSI `WRITE BUFFER` command down the virtio-scsi queue.

3. In `ctl_write_buffer`, the mis-set flag causes the associated buffer to be
   freed during processing while still referenced; at command completion the
   freed buffer is touched again → kernel UAF. Reclaiming that allocation with
   attacker-shaped data turns the dangling use into a corruption primitive.

!!! warning "Two reachability vectors"
    The same `ctl(4)` code is reachable **remotely** by a malicious iSCSI
    initiator on hosts that export CTL/iSCSI targets — hence the CISA-ADP CVSS
    9.8 (network) alongside the local guest-to-host vector (NIST 8.8, S:C).

## Detection

- **Host-side:** Kernel panic / UAF report (KASAN on instrumented kernels)
  attributing the fault to `ctl_write_buffer` or CTL command completion.
- **Behavioral:** A guest or iSCSI initiator sending `WRITE BUFFER` commands in
  patterns designed to win the free/use window is suspicious; SCSI command
  auditing on the target can surface it.

## Mitigation

- **Patch:** Apply FreeBSD-SA-24:11.ctl (corrected 2024-09-04: 13.3-p5,
  14.0-p9, 14.1-p3); the fix corrects the flag handling so the buffer is not
  freed/reused incorrectly at completion. The advisory bundles related CTL CVEs.
- **Exposure reduction:** Do not export untrusted CTL/iSCSI targets; restrict
  which guests are given virtio-scsi backed by the host CTL.

## References

- [FreeBSD-SA-24:11.ctl](https://www.freebsd.org/security/advisories/FreeBSD-SA-24:11.ctl.asc)
- [NVD — CVE-2024-45063](https://nvd.nist.gov/vuln/detail/CVE-2024-45063)
