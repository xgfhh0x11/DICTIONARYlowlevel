# VMware ESXi storage controller out-of-bounds read/write (CVE-2024-22273)

> An out-of-bounds read/write in the emulated storage controllers of VMware ESXi, Workstation, and Fusion lets a guest with a storage controller attached cause a denial of service or, chained with other bugs, execute code on the hypervisor (VMSA-2024-0011).

## Mechanism

!!! note
    Each virtual disk is fronted by an emulated storage controller (SCSI/SATA/NVMe
    family) implemented in the host `vmx` device-emulation code. The guest driver
    programs the controller by writing command descriptors — buffer addresses,
    transfer lengths, sector/LBA counts, and scatter-gather list entries — into
    controller registers and shared rings. The isolation invariant is that every
    such guest-supplied length/offset must be validated against the real bounds of
    the host-side DMA/buffer staging area before the host reads or writes it.
    CVE-2024-22273 is a combined out-of-bounds **read** (CWE-125) and **write**
    (CWE-787): a malformed command descriptor drives a transfer whose length or
    index runs past the intended buffer, so the host either copies adjacent memory
    back to the guest (leak) or writes guest-controlled data outside the buffer
    (corruption) — both crossing the guest→host boundary inside `vmx`.

This is the recurring "emulated storage/DMA descriptor not bounds-checked"
pattern; compare the write-side primitive in
[Out-of-bounds write](../primitive/out-of-bounds-write.md) and the integer-arithmetic feeder
in [Integer overflow to buffer overflow](../primitive/integer-overflow-to-buffer-overflow.md).

## Walkthrough

Public reference: VMSA-2024-0011 / CVE-2024-22273, reported by Hao Zheng (@zhz)
and Jiaqing Huang (@s0duku) of the TianGong Team, Legendsec, Qi'anxin Group.
Conceptual, non-weaponized path:

??? example "High-level conceptual steps"
    1. In a guest with a storage controller enabled, the in-guest driver builds a
       storage command (descriptor + scatter-gather list) and submits it via the
       controller's registers/ring.
    2. A crafted descriptor declares a transfer length or list index that exceeds
       the host staging buffer's real size.
    3. The host controller-emulation code uses the guest value without an adequate
       bounds check, performing the I/O past the buffer end.
    4. Out-of-bounds read returns adjacent host memory to the guest (leak);
       out-of-bounds write places guest-controlled bytes into adjacent host
       memory (corruption). On a non-shaped attempt the result is a `vmx` crash —
       a denial of service of that VM/host worldlet.

!!! warning
    Patched issue documented for the bug *class*. The advisory rates it as
    achieving hypervisor code execution only "in conjunction with other issues";
    by itself the dependable outcome is DoS. No descriptor layouts, offsets, or
    PoC are provided here.

## Detection

- Host telemetry: `vmx` worldlet panics / core dumps and `vmkernel.log` storage
  stack warnings correlated with malformed storage controller commands from a
  guest.
- Storage I/O anomalies: bursts of invalid/oversized SCSI/SATA/NVMe descriptors,
  scatter-gather entries with out-of-range lengths, or repeated controller resets
  driven by a single VM.
- Repeated `vmx` crashes tied to one VM's storage activity are a strong signal of
  fuzzing/exploitation of this surface (DoS being the easy outcome).
- Chain awareness: an OOB read/write storage primitive is exactly the kind of
  building block combined with other ESXi bugs for an escape — treat storage-stack
  `vmx` crashes as potential escape reconnaissance, not just instability.

## Mitigation

- Patch per VMSA-2024-0011: ESXi 7.0.x → upgrade build 23794019; ESXi 8.0.x →
  upgrade build 23305545; apply the corresponding Workstation/Fusion fixes from
  the advisory Response Matrix.
- Hardening: remove unneeded storage controllers from VMs to shrink the attack
  surface; keep the number of attached controllers minimal.
- Defense-in-depth: maintain `vmx` worldlet sandboxing and monitor for repeated
  storage-induced crashes.

## References

- [VMSA-2024-0011 (Broadcom support portal)](https://support.broadcom.com/web/ecx/support-content-notification/-/external/content/SecurityAdvisories/0/24308)
- [GitHub Advisory GHSA-9mq7-wpm3-gv26 (CVE-2024-22273)](https://github.com/advisories/GHSA-9mq7-wpm3-gv26)
- [Rapid7: VMSA-2024-0011 CVE-2024-22273 out-of-bounds read/write](https://www.rapid7.com/db/vulnerabilities/vmsa-2024-0011-cve-2024-22273/)
