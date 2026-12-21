# VMware Workstation guest-to-host RCE

> VMware Workstation/Fusion guest-to-host code execution via an out-of-bounds write in the emulated e1000 network device (CVE-2018-6973, VMSA-2018-0022).

## Mechanism

!!! note
    The e1000 virtual NIC is emulated inside the host `vmware-vmx` process. The
    isolation invariant is that guest-driven NIC state — descriptor rings,
    register programming, and the packet data the device assembles — must be
    bounds-checked before the host copies or processes it. CVE-2018-6973 is an
    out-of-bounds **write** (CWE-787) in that e1000 emulation: a guest driving
    the virtual NIC reaches a path where guest-controlled state directs a write
    outside the intended buffer into adjacent host memory. Because the write
    lands in the privileged host process, it crosses the guest→host boundary and
    "may allow a guest to execute code on the host."

This is the device-emulation memory-safety class shared by the VMware SVGA
escapes (see [Cloudburst](cloudburst.md)) and by QEMU NIC emulation bugs (see
[QEMU e1000 large-packet buffer overflow](qemu-e1000-large-packet-buffer-overflow.md)).

## Walkthrough

Public reference: NVD CVE-2018-6973 and VMSA-2018-0022 (reported via Trend Micro
ZDI). Conceptual reproduction path (illustrative — public sources state the
class, not a weaponized chain):

1. From the guest, load/drive the e1000 NIC and program its descriptor rings and
   control registers.
2. Arrange guest-controlled descriptor/length state such that the host e1000
   emulation computes a destination or copy length that exceeds the backing
   buffer.
3. The host performs an out-of-bounds write into memory adjacent to that buffer
   inside `vmware-vmx`.
4. Shaping host memory (heap/pointer state) around the corrupted region is the
   path from OOB write to host code execution.

Expected observable: on a non-exploit attempt, `vmware-vmx` crashes following
abnormal e1000 descriptor-ring / register activity from a guest.

!!! warning
    Historical, patched issue documented for the bug class. Conceptual only; NVD
    publishes the class (e1000 OOB write → guest code exec on host) but not
    weaponization detail.

## Detection

- Host-side: `vmware-vmx` crashes correlated with guest e1000 activity.
- Guest-integrity: abnormal NIC descriptor-ring / register manipulation
  inconsistent with a normal driver.
- Prefer patched emulation; where appropriate use vmxnet3 instead of legacy
  e1000 to change the attack surface.

## Mitigation

- Apply VMSA-2018-0022: fixed in **VMware Workstation 14.1.3** and **Fusion
  10.1.3** (Workstation 14.x / Fusion 10.x before those are affected; CVSS 8.8).
- Defense in depth: sandbox / least-privilege the device-emulation process so a
  host-process compromise is not full host control.

## References

- NVD, CVE-2018-6973, <https://nvd.nist.gov/vuln/detail/CVE-2018-6973>
- VMSA-2018-0022 (Broadcom/VMware Security Advisory),
  <https://support.broadcom.com/web/ecx/support-content-notification/-/external/content/SecurityAdvisories/0/23547>
