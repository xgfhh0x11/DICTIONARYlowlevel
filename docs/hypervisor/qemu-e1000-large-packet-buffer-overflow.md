# QEMU e1000 large-packet buffer overflow (SBP/LPE disabled)

> A guest-reachable buffer overflow (CVE-2012-6075) in QEMU's emulated Intel e1000 NIC where `e1000_receive()` copied an oversized frame into a guest-allocated RX buffer without enforcing the 1522-byte limit the guest driver assumes, when the SBP and LPE flags are disabled.

## Mechanism

!!! note
    QEMU emulates the Intel e1000 NIC inside the host process. Real e1000 hardware
    only forwards a too-large frame to the guest if **LPE** (Large Packet Enable) or
    **SBP** (Store Bad Packet) is set in the RCTL register; otherwise oversized frames
    are dropped. Guest drivers rely on that contract and size their receive (RX)
    descriptor buffers for the normal maximum Ethernet/VLAN frame (1522 bytes). The
    isolation invariant is that `e1000_receive()` must replicate the hardware's size
    filtering before DMA-ing a frame into the guest buffer. CVE-2012-6075 is a missing
    size check: with LPE and SBP **disabled**, `e1000_receive()` still wrote a frame
    larger than the guest expected into the guest's RX buffer, overflowing it and
    corrupting guest memory — a crash or potential guest-code-execution primitive
    driven by an attacker-controlled (e.g. external/remote) packet.

The frame source is the emulated network backend, so a remote attacker who can deliver
a large frame to the guest's vNIC (or a guest cooperating via loopback) drives the
overflow. The boundary crossed here is the trust boundary between emulated hardware
and the guest driver's buffer-sizing assumption; the overflow lands in guest RAM.

## Walkthrough

Public, already-patched material: the QEMU fix commit and the NVD record. Conceptual
path only.

1. Guest driver programs RX descriptors sized for the standard max frame and leaves
   `E1000_RCTL_LPE` and `E1000_RCTL_SBP` clear in RCTL.
2. A frame larger than 1522 bytes arrives at the emulated NIC. Pre-patch
   `e1000_receive()` did not reject it and copied the whole frame into the guest
   buffer, writing past its end.
3. The fix adds an explicit size gate at the top of `e1000_receive()`:

!!! warning
    Historical, patched issue documented for the bug class. No exploit offsets or
    guest heap layout are provided.

??? example "Patched bound (from the CVE-2012-6075 fix)"
    ```c
    #define MAXIMUM_ETHERNET_VLAN_SIZE 1522
    ...
    /* discard oversized frames when neither long-packet nor
       store-bad-packet is enabled, matching real hardware */
    if (size > MAXIMUM_ETHERNET_VLAN_SIZE
        && !(s->mac_reg[RCTL] & E1000_RCTL_LPE)
        && !(s->mac_reg[RCTL] & E1000_RCTL_SBP)) {
        return size;
    }
    ```

Expected observable on a vulnerable build: guest OS crash / memory corruption after an
oversized frame is delivered while LPE/SBP are clear.

## Detection

- Guest side: e1000 RX corruption / panics that correlate with arrival of frames
  larger than the configured MTU while LPE/SBP are disabled.
- Host/backend side: monitoring the emulated NIC for frames exceeding
  `MAXIMUM_ETHERNET_VLAN_SIZE` reaching `e1000_receive()` on an unpatched build;
  unusually large inbound frames toward a guest vNIC.

## Mitigation

- Apply the QEMU fix for CVE-2012-6075 (size check in `e1000_receive()` against
  `MAXIMUM_ETHERNET_VLAN_SIZE` honoring the LPE/SBP flags).
- Where possible prefer a paravirtualized NIC (virtio-net) or a maintained device
  model over legacy emulated e1000 for untrusted networks.
- Defense-in-depth: deprivilege/sandbox the device-emulation process (seccomp,
  SELinux/sVirt) so memory corruption is contained.

## References

- NVD — CVE-2012-6075: https://nvd.nist.gov/vuln/detail/CVE-2012-6075
- QEMU fix commit (hw/e1000.c, `MAXIMUM_ETHERNET_VLAN_SIZE`): https://gitlab.com/qemu-project/qemu/-/commit/b0d9ffcd0251161c7c92f94804dcf599dfa3edeb
