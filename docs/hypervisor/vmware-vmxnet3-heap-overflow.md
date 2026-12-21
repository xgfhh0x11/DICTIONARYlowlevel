# VMware vmxnet3 heap overflow (CVE-2020-3971)

> A heap-overflow class bug in VMware's emulated vmxnet3 network adapter lets a guest read privileged host physical memory adjacent to an emulation buffer — a guest-to-host information disclosure.

## Mechanism

!!! note "Bug class: heap out-of-bounds access driven by guest vmxnet3 ring state"
    The vmxnet3 paravirtual NIC is emulated in the **host** VMX userworld. The
    guest driver shares descriptor rings and packet buffers with the host and
    programs the device through registers and a shared control region. The host
    walks the guest-authored rings, reading lengths and buffer addresses to move
    packet data between guest-supplied buffers and host-side staging buffers.

    The boundary is crossed because a size or offset derived from guest-controlled
    ring/descriptor state is used to index or copy relative to a host heap buffer
    **without correctly bounding it** to that buffer. When the access runs past
    the end of the host allocation, the host reads adjacent heap memory — memory
    that belongs to the host VMX process and may contain privileged information
    from physical memory — and that out-of-bounds content is returned along the
    emulated data path the guest can observe.

    The invariant being violated is *every guest-supplied length/offset must be
    validated against the host buffer it acts on before use*. Although the bug is
    a heap-overflow class flaw, the disclosed impact (per the CVSS vector
    `C:H/I:N/A:N`) is **confidentiality only** — an out-of-bounds *read* / info
    leak rather than a host-code-execution write primitive. It is a good example
    of how a single bug class (unbounded heap access) yields a read-side leak or a
    write-side corruption depending on which direction the unchecked field steers.

## Walkthrough

!!! warning
    Historical and **patched** (VMSA-2020-0015, 2020). Conceptual reconstruction
    from the public CVE/advisory only — no offsets, struct layouts, or exploit.

1. The guest loads the vmxnet3 driver and configures the device's descriptor
   rings and shared buffers in guest memory.
2. The guest programs a descriptor with a length or offset that, when applied by
   the host, reaches beyond the host's staging buffer for that ring slot.
3. The host emulator processes the descriptor and reads packet data using the
   out-of-range size/offset, pulling in adjacent host heap memory.
4. The over-read content flows back to the guest through the emulated receive /
   completion path, disclosing privileged host (physical) memory to the guest.

??? example "Conceptual OOB read (illustrative only)"
    ```text
    host: desc = read_ring_descriptor(guest)     // attacker-authored
          len  = desc.length                      // unvalidated vs host_buf
          emit_to_guest(host_buf, len)            // len > sizeof(host_buf) -> over-read
    ```
    Only the use of an unchecked guest-supplied length is load-bearing; concrete
    sizes and offsets are intentionally omitted.

## Detection

- **VMX crashes / core dumps**: while the primary impact is a silent read, an
  over-read that touches an unmapped page faults `vmware-vmx`, logged in
  `vmware.log` (Backtrace/CoreDump/MonitorPanic) and correlated with guest
  network activity.
- **ESXi vmkernel logs**: sporadic `vmx` userworld terminations or ZDUMPs for a
  VM exercising vmxnet3 with abnormal ring/descriptor parameters.
- **Behavioral signal**: a guest programming vmxnet3 descriptors with anomalous
  lengths/offsets, or driving unusual ring reconfigurations, especially in a VM
  whose workload does not justify the pattern, is suspicious. Info-leak
  exploitation is largely silent, so this device-level anomaly is the more
  reliable signal than a crash.
- **EDR / host telemetry**: recurring per-VM `vmware-vmx` faults or core dumps
  under the VM directory.

## Mitigation

- **Patch** to the fixed builds from VMSA-2020-0015:
  - ESXi 6.5: `ESXi650-201907101-SG`
  - ESXi 6.7: `ESXi670-201904101-SG`
  - Workstation 15.x: **15.0.2**
  - Fusion 11.x: **11.0.2**
- **Reduce attack surface**: where the paravirtual NIC is not required, use a
  different emulated adapter or remove unused network adapters so the vmxnet3
  emulation path is not exposed.
- **OS/compiler defense**: the durable fix is to bound every guest-supplied
  descriptor length/offset against the host staging buffer before copying;
  host-side heap hardening and zeroing of staging buffers reduce the value of any
  residual over-read.

## References

- [NVD: CVE-2020-3971](https://nvd.nist.gov/vuln/detail/CVE-2020-3971)
- [VMSA-2020-0015 (vmware.com mirror)](https://www.vmware.com/security/advisories/VMSA-2020-0015.1.html)
- [Rapid7: VMSA-2020-0015 / CVE-2020-3971](https://www.rapid7.com/db/vulnerabilities/vmsa-2020-0015-cve-2020-3971/)
