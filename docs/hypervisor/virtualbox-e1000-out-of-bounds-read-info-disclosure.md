# VirtualBox E1000 out-of-bounds read info disclosure (CVE-2021-2321)

> An integer underflow in VirtualBox's E1000 TX path yields an out-of-bounds (BSS) read, leaking host hypervisor memory to the guest.

## Mechanism

!!! note "Bug class / invariant"
    VirtualBox emulates the **E1000** NIC. As with the related write bug, the TX length math
    subtracts a guest-influenced accumulated length from a maximum:
    `u16MaxPktLen - u16TxPktLen`. The invariant is that `u16TxPktLen` is reset/bounded so the
    subtraction never underflows.

    CVE-2021-2321 is the **read** variant: a crafted TX-descriptor sequence leaves `u16TxPktLen`
    non-zero where the code assumes it is zero, so the subtraction underflows to a large length.
    The device then reads beyond the packet buffer — a "BSS out-of-bounds read" of host hypervisor
    memory, an [information-leak / memory-disclosure](../primitive/information-leak-memory-disclosure.md)
    primitive.

The conceptual root cause is the same integer-underflow-from-guest-state pattern as the write bug,
but the consumed length drives a read, so impact is confidentiality-only.

## Walkthrough

!!! warning "Conceptual only"
    High-level model from the STAR Labs advisory and NVD. No exploit, offsets, or gadgets are
    provided.

1. **Stage descriptor state** (as a privileged guest) so `u16TxPktLen` is non-zero when the
   length subtraction runs.
2. **Underflow the length.** `u16MaxPktLen - u16TxPktLen` wraps to a large value.
3. **Read out of bounds.** The device reads past the packet buffer into host BSS/hypervisor
   memory.
4. **Leak to the guest** (CVSS C:H, scope changed — confidentiality only).

## Detection

!!! note "Host / telemetry signals"
    - **Malformed E1000 TX descriptor chains** from a guest.
    - **Inventory:** flag hosts on VirtualBox earlier than 6.1.20.
    - **EDR:** anomalous read patterns in the VMM (pure reads are hard to observe directly).

## Mitigation

!!! note "Patch & hardening"
    - **Apply the Oracle patch.** Fixed in VirtualBox **6.1.20** (Oracle Critical Patch Update,
      April 2021).
    - **Keep VirtualBox current** via Oracle Critical Patch Updates.
    - **Prefer paravirtualized NICs** over the emulated E1000; only run trusted guests.

## References

- [NVD — CVE-2021-2321](https://nvd.nist.gov/vuln/detail/CVE-2021-2321)
- [STAR Labs — Oracle VirtualBox E1000 BSS Out-Of-Bounds Read (CVE-2021-2321)](https://starlabs.sg/advisories/21/21-2321/)
