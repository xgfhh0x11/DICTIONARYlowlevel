# VMware Workstation PVSCSI controller heap overflow (shader heap spray escape)

> Pwn2Own Berlin 2025 VMware guest-to-host escape (CVE-2025-41238, VMSA-2025-0013): a heap overflow in the PVSCSI paravirtual SCSI controller's scatter-gather handling, paired with graphics-shader/URB heap spray, for host code execution.

## Mechanism

!!! note
    The PVSCSI (paravirtual SCSI) controller is emulated in the host
    `vmware-vmx` process. Guests submit scatter-gather (S/G) lists describing
    DMA segments; the isolation invariant is that the host must size its S/G
    buffer to the number of guest-supplied entries before copying them. Per
    Synacktiv's writeup, `PVSCSI_FillSGI()` allocates a 0x4000-byte buffer when
    the guest provides more than 512 S/G entries, but on each reallocation the
    size passed to `UtilSafeRealloc1()` is hardcoded to 0x4000 instead of growing
    with the entry count. Past ~1024 entries (each S/G element is 16 bytes:
    8-byte address + 8-byte length) the copy writes out of bounds into adjacent
    host heap — a guest-controlled heap overflow inside the privileged host
    process, crossing the guest→host boundary.

This is the same device-emulation heap-corruption class as other controller
escapes (see [VMware VMCI integer underflow OOB write](vmware-vmci-integer-underflow-out-of-bounds-write.md)
and [QEMU IDE/ATAPI heap overflow](qemu-ide-atapi-heap-overflow-on-atapi-command-processing.md)).

## Walkthrough

Public reference: Synacktiv's "On the clock: Escaping VMware Workstation at
Pwn2Own Berlin 2025" and VMSA-2025-0013. Conceptual reproduction path
(illustrative — from the public writeup, no weaponized end-to-end chain):

1. From the guest, drive the PVSCSI controller and submit an S/G list with more
   than 512 entries so `PVSCSI_FillSGI()` takes the 0x4000-allocation path.
2. Keep adding entries; because the realloc size is fixed at 0x4000, beyond
   ~1024 16-byte entries the host writes past the allocation into neighbouring
   heap chunks.
3. Shape the host heap so the overflow lands on useful state. Synacktiv used
   graphics **shader** objects and **URBs** (via the UHCI emulator) as spray
   primitives, a "Ping-Pong" technique against the Windows LFH "Last Freed"
   pointer, and a backdoor-channel timing side channel to defeat LFH
   randomization. (Conceptual — these are the public technique names, not
   reproduced offsets.)

Expected observable: on a non-exploit attempt, `vmware-vmx` heap-corruption
crash following a guest issuing an anomalously large PVSCSI S/G list.

!!! warning
    Patched issue documented for the bug class. Conceptual only — no exploit
    geometry, spray offsets, or host layout.

## Detection

- Alert on guests issuing PVSCSI S/G lists with anomalously large entry counts
  (>512 / >1024).
- Host-side: `vmware-vmx` heap-corruption crashes, especially with concurrent
  unusual shader-allocation / URB activity.
- Restrict or patch PVSCSI where the paravirtual controller is not required.

## Mitigation

- Apply VMSA-2025-0013: fixed in **Workstation 17.6.4**, **Fusion 13.6.4**, and
  ESXi 7.0/8.0 update builds. No workaround is offered (CVSS 9.3).
- Defense in depth: sandbox / least-privilege device emulation so host-process
  compromise is not full host control.

## References

- Synacktiv, "On the clock: Escaping VMware Workstation at Pwn2Own Berlin 2025",
  <https://www.synacktiv.com/en/publications/on-the-clock-escaping-vmware-workstation-at-pwn2own-berlin-2025>
- VMSA-2025-0013 (Broadcom/VMware Security Advisory),
  <https://support.broadcom.com/web/ecx/support-content-notification/-/external/content/SecurityAdvisories/0/35877>
