# VMware UHCI USB controller bug (Universal Host Control Interface)

> A guest-to-host out-of-bounds write (ZDI-19-421) in VMware's emulated USB 1.1 UHCI controller: a crafted Transfer Descriptor with an oversized MaxLen overflows a host URB heap buffer, used by the Fluoroacetate team at Pwn2Own to escape to the host.

## Mechanism

!!! note
    The UHCI controller is emulated in the host `vmware-vmx` process. The guest
    driver builds a linked list of Transfer Descriptors (TDs) in guest memory; the
    host walks them in `uhci_parse_td_list()` and copies packet payloads into a
    URB (USB Request Block) buffer allocated by `Vusb_NewUrb()`. The host sizes
    that buffer from an expected per-device packet length times the TD count, but
    the per-TD `MaxLen` field is itself guest-controlled and can be up to 0x3ff
    bytes — far larger than the 0x20/0x30-byte packets the buffer was sized for.
    The invariant violated: **each TD's declared length must be re-validated
    against the actual URB buffer size before copying.** Because it is not, a
    single TD (Packet ID OUT, 0xE1) with a large `MaxLen` writes past the URB heap
    chunk — a guest → host OOB write.

This is the canonical device-backend "trust the descriptor length" failure; see
also the broader
[QEMU MMIO/PIO callback memory corruption](qemu-device-emulation-mmio-pio-callback-memory-corruption.md)
class.

## Walkthrough

Public, patched issue (VMSA-2019-0005, analysis on Workstation 15.0.3).
Conceptual path from the cited write-up:

1. In the guest, attach/drive a USB device routed through the UHCI controller.
2. Build a TD frame list where the host computes total allocation as
   `max_device_packet_length * num_tds` (e.g. a ~0x1800-byte Bluetooth URB).
3. Set one TD's Packet ID to OUT (0xE1) and its `MaxLen` to more than 0x40 (up to
   0x3ff), so `uhci_parse_td_list()` copies more bytes than the URB holds —
   overflowing toward 0x8000 bytes in the published analysis.
4. Groom the host heap so the overflow lands on a useful object, then pivot to
   host code execution.

Observable on a failed attempt: `vmware-vmx` crash after anomalous UHCI TD
programming.

!!! warning
    Patched/historical; documented for the bug class. No host layout or shellcode
    provided.

## Detection

- Host: `vmware-vmx` crashes tied to a guest's USB activity.
- Config: identify VMs with virtual USB controllers enabled to scope exposure.

## Mitigation

- Patch to VMware Workstation 15.0.4+ (VMSA-2019-0005) / corresponding
  Fusion/ESXi builds.
- Remove the virtual USB controller from VMs that don't need USB passthrough.
- The fix added a bounds check in `uhci_parse_td_list()` validating per-TD length.

## References

- [nafod: Pwning VMware, Part 2 — ZDI-19-421, a UHCI bug](https://nafod.net/blog/2020/02/29/zdi-19-421-uhci.html)
- [Zero Day Initiative: Taking Control of VMware Through the UHCI (Part 2)](https://www.thezdi.com/blog/2019/8/15/taking-control-of-vmware-through-the-universal-host-control-interface-part-2)
