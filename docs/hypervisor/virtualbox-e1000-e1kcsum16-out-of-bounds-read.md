# VirtualBox E1000 e1kCSum16 out-of-bounds read (CVE-2020-2894)

> An insufficiently validated "checksum end" field in VirtualBox's E1000 TX checksum path lets a guest read host memory past the packet buffer (information disclosure).

## Mechanism

!!! note "Bug class / invariant"
    VirtualBox emulates the Intel **E1000** NIC. When offloading TX checksums, the device walks a
    range of the packet defined by guest-supplied `css` (checksum start), `cso` (checksum offset),
    and `cse` (checksum end). The invariant is that all three must be validated against the actual
    packet length.

    In `e1kInsertChecksum()` (which calls the `e1kCSum16` checksum routine), the code validates
    `css`/`cso` against the packet length but only checks `cse < css` — it never confirms `cse`
    is within `u16PktLen`. A guest that sets `cse` larger than the packet length makes the
    checksum loop read **past the packet buffer**, an
    [out-of-bounds read](../primitive/information-leak-memory-disclosure.md) of host VMM memory.

The conceptual root cause is an incomplete bounds check: one of three attacker-controlled offsets
is left unvalidated, turning a checksum walk into a host-memory disclosure.

## Walkthrough

!!! warning "Conceptual only"
    High-level model from the STAR Labs advisory and NVD. No exploit, offsets, or gadgets are
    provided.

1. **Craft a TX packet** (as a privileged guest) with a `cse` larger than the real packet length.
2. **Pass the partial check.** `cse < css` is the only guard; an oversized `cse` slips through.
3. **Read past the buffer.** The checksum loop walks beyond the packet into adjacent host memory.
4. **Leak host data** back toward the guest (CVSS C:H only — confidentiality).

## Detection

!!! note "Host / telemetry signals"
    - **Malformed E1000 TX descriptors:** guests emitting packets with inconsistent checksum
      offsets/lengths.
    - **Inventory:** flag hosts on VirtualBox earlier than 5.2.40 / 6.0.20 / 6.1.6.
    - **EDR:** anomalous read patterns in the VMM, though pure reads are hard to observe.

## Mitigation

!!! note "Patch & hardening"
    - **Apply the Oracle patch.** Fixed in VirtualBox **5.2.40 / 6.0.20 / 6.1.6** (Oracle Critical
      Patch Update, April 2020).
    - **Keep VirtualBox current** via Oracle Critical Patch Updates.
    - **Only run trusted guests;** prefer paravirtualized NICs where the emulated E1000 is not
      required.

## References

- [NVD — CVE-2020-2894](https://nvd.nist.gov/vuln/detail/CVE-2020-2894)
- [STAR Labs — Oracle VirtualBox e1kInsertChecksum Out-of-Bounds Read (CVE-2020-2894)](https://starlabs.sg/advisories/20/20-2894/)
