# VMware virtual USB UHCI OOB read/write guest-to-host (CVE-2019-5518)

> An out-of-bounds read/write in VMware's emulated USB 1.1 UHCI controller lets a guest with a virtual USB controller read or corrupt host VMX memory outside an emulation buffer, enabling guest-to-host code execution.

## Mechanism

!!! note "Bug class: missing/incorrect bounds check on guest-authored UHCI schedule"
    The virtual USB 1.1 UHCI (Universal Host Controller Interface) is emulated in
    the **host** VMX userworld. The guest builds a transfer schedule — a frame
    list pointing at Queue Heads (QH) and Transfer Descriptors (TD) — in **guest
    physical memory**, and the host walks that schedule to perform emulated USB
    I/O. Each TD carries pointers, a transfer length, and buffer addresses that
    the host dereferences and copies to/from a host-side buffer.

    The boundary is crossed because a length or index field taken from a
    guest-controlled TD is used to read or write a host buffer **without (or with
    an incorrect) bounds check** against that buffer's true size. When the guest
    supplies an out-of-range length or a buffer/index that walks past the
    allocation, the host's copy or array access runs out of bounds — a read
    discloses adjacent host memory, a write corrupts it.

    The invariant being violated is *every guest-supplied size and offset must be
    validated against the host buffer it indexes, before use*. Because the schedule
    is fully attacker-authored, any field the host trusts as in-range becomes an
    OOB read/write primitive. Combined with control over neighbouring host heap
    contents, the write primitive escalates to host code execution.

## Walkthrough

!!! warning
    Historical and **patched** (VMSA-2019-0005, 2019). Conceptual reconstruction
    from the public CVE/advisory only — no offsets, struct layouts, or exploit.

1. The guest enables a virtual USB controller and programs the UHCI registers to
   point the controller at a frame list / schedule in guest physical memory.
2. The guest crafts a TD whose transfer length, buffer pointer, or index field
   is out of the range the host buffer can accommodate.
3. The host emulator processes the schedule and uses the malicious field to copy
   into or out of its fixed host buffer, reading or writing past the end of the
   allocation.
4. The OOB read leaks adjacent host memory back to the guest, or the OOB write
   corrupts neighbouring host heap state; with grooming the write yields host
   code execution.

??? example "Conceptual OOB access (illustrative only)"
    ```text
    host: td  = read_descriptor(guest_phys)         // attacker-authored
          len = td.transfer_length                  // unvalidated
          copy(host_buf, guest_buf, len)            // len > sizeof(host_buf) -> OOB
    ```
    Only the use of an unchecked guest-supplied length/index is load-bearing;
    concrete sizes and offsets are intentionally omitted.

## Detection

- **VMX crashes / core dumps**: `vmware-vmx` faults in `vmware.log`
  (Backtrace/CoreDump/MonitorPanic) that coincide with guest USB controller
  activity indicate an OOB write hitting unmapped or guard memory.
- **ESXi vmkernel logs**: per-VM `vmx` userworld terminations or ZDUMPs,
  frequently clustered as the attacker tunes the malicious descriptor.
- **Behavioral signal**: a guest configuring/ringing a UHCI controller and
  submitting USB transfers with anomalous length fields, especially from a VM
  with no legitimate USB passthrough need, is suspicious.
- **EDR / host telemetry**: recurring per-VM `vmware-vmx` restarts and new core
  dump files under the VM directory.

## Mitigation

- **Patch** to the fixed builds from VMSA-2019-0005:
  - ESXi 6.0 / 6.5 / 6.7: `ESXi600-201903001` / `ESXi650-201903001` /
    `ESXi670-201903001` (builds 13003896 / 13004031 / 13004448).
  - Workstation 14.x: **14.1.7**; 15.x: **15.0.4**.
  - Fusion 10.x: **10.1.6**; 11.x: **11.0.3**.
- **Reduce attack surface (workaround)**: remove the virtual USB 1.1 controller
  from the VM. Note that adding a virtual USB 2.0 (EHCI) controller also adds a
  USB 1.1 controller by default, so removing USB 2.0 removes the vulnerable 1.1
  path as well.
- **OS/compiler defense**: the durable fix is to validate every guest-supplied
  TD length/index against the host buffer size before the copy; host-side heap
  hardening limits the impact of any residual OOB write.

## References

- [NVD: CVE-2019-5518](https://nvd.nist.gov/vuln/detail/CVE-2019-5518)
- [Rapid7: VMSA-2019-0005 / CVE-2019-5518](https://www.rapid7.com/db/vulnerabilities/vmsa-2019-0005-cve-2019-5518/)
- [Broadcom KB: workaround for CVE-2019-5518 and CVE-2019-5519](https://knowledge.broadcom.com/external/article/318679/vmware-vsphere-esxi-workstation-and-fusi.html)
