# VMware Workstation Backdoor/RPCI uninitialized-memory escape

> Pwn2Own Vancouver 2023 VMware Workstation guest-to-host chain (CVE-2023-20870 uninitialized-heap info leak + CVE-2023-20869 stack buffer overflow) in the emulated USB/Bluetooth device path reached through the backdoor/RPCI-adjacent virtual-device surface.

## Mechanism

!!! note
    VMware Workstation emulates virtual devices inside the host user-space
    process `vmware-vmx`. The isolation invariant is that every byte of
    guest-supplied device state — USB Request Blocks (URBs), L2CAP/SDP packets,
    register and FIFO contents — must be initialized and bounds-checked before
    the host acts on it. The Pwn2Own 2023 chain breaks two facets of that
    invariant in the virtual Bluetooth component (`VBluetooth`), which is
    reachable when "Share Bluetooth devices with the virtual machine" is
    enabled: (1) **uninitialized host heap** is returned to the guest
    (CVE-2023-20870, OOB read / info leak), and (2) a **guest-controlled length
    overflows a fixed stack buffer** (CVE-2023-20869, stack-based overflow).
    Because this parsing runs in the privileged `vmware-vmx` host process,
    leaking its memory defeats host ASLR and corrupting its stack yields host
    code execution — an out-of-VM escape.

This is the same "trust guest-supplied device descriptors" failure class as the
SVGA display escapes (see [Cloudburst](cloudburst.md)) and QEMU device-emulation
corruption (see
[QEMU device-emulation MMIO/PIO callback memory corruption](qemu-device-emulation-mmio-pio-callback-memory-corruption.md)).

## Walkthrough

Public reference: ZDI's writeup and VMSA-2023-0008. Conceptual reproduction path
(illustrative, from the public material — no weaponized chain):

1. From the guest, drive the emulated USB controller to submit URBs. Per ZDI,
   `VUsbBluetooth_OpNewUrb()` allocates a buffer via `RBuf_New()`→`malloc` and
   leaves it uninitialized; the `urb_actualsize` field is taken from
   guest-controllable `total_urb_len` without validation.
2. Submit an URB with an invalid opcode so `urb_actualsize` is never overwritten;
   `UHCI_UrbResponse()` then returns the uninitialized host heap bytes back to the
   guest, leaking `vmware-vmx` pointers (CVE-2023-20870) and defeating host ASLR.
3. Establish a Bluetooth L2CAP connection (`L2CAP_CMD_CONN_REQ` to the signalling
   CID, PSM 0x1) and exercise the Service Discovery Protocol. Per ZDI,
   `SDPData_ReadElement()` reads a size descriptor and passes a guest-controlled
   `size` into `SDPData_ReadRawInt()`, overflowing a fixed-size stack buffer
   (CVE-2023-20869).
4. Combine the leak and the overflow to redirect host control flow in
   `vmware-vmx`.

Expected observable: on a non-exploit attempt, `vmware-vmx` aborts on a stack
canary / crashes following anomalous Bluetooth URB/SDP traffic from a guest.

!!! warning
    Historical, patched issue documented for the bug class. The note is conceptual
    and provides no exploit offsets or host memory layout.

## Detection

- Inventory VMs with Bluetooth sharing enabled — the device surface is only
  reachable in that configuration (VMware KB91760).
- Host-side: `vmware-vmx` crashes / stack-protector aborts correlated with guest
  Bluetooth (URB, L2CAP, SDP) activity.
- Guest-integrity: a guest issuing Bluetooth SDP traffic / malformed URBs when no
  Bluetooth workload is expected is anomalous.

## Mitigation

- Apply VMSA-2023-0008: fixed in **VMware Workstation 17.0.2** and **Fusion
  13.0.2** (vulnerable example build 17.0.1).
- Workaround per VMware: disable "Share Bluetooth devices with the virtual
  machine" to remove the `VBluetooth` attack surface.
- Defense in depth: run device emulation with reduced privileges/sandboxing so a
  `vmware-vmx` compromise is not full host control.

## References

- ZDI, "CVE-2023-20869/20870: Exploiting VMware Workstation at Pwn2Own Vancouver",
  <https://www.thezdi.com/blog/2023/5/17/cve-2023-2086920870-exploiting-vmware-workstation-at-pwn2own-vancouver>
- VMSA-2023-0008 (Broadcom/VMware Security Advisory),
  <https://support.broadcom.com/web/ecx/support-content-notification/-/external/content/SecurityAdvisories/0/23670>
