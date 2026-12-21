# VirtualBox E1000 integer underflow guest-to-host write (CVE-2019-2722)

> An integer underflow in VirtualBox's E1000 fallback TX path produces a huge copy length, driving an out-of-bounds heap write in the host VMM — a guest-to-host escape.

## Mechanism

!!! note "Bug class / invariant"
    VirtualBox emulates the **E1000** NIC. In the fallback TX assembly path, the device computes
    how many more bytes a packet needs as `cb = u16MaxPktLen - u16TxPktLen`. The invariant is that
    `u16TxPktLen` (driven by guest-supplied TX descriptors) never exceeds `u16MaxPktLen`.

    When a guest crafts descriptors so that `u16TxPktLen > u16MaxPktLen`, the subtraction
    **underflows** to a very large unsigned value. That value is passed into
    `e1kFallbackAddSegment()`, which then `PDMDevHlpPhysRead()`s an oversized guest buffer into the
    host `aTxPacketFallback` buffer — an
    [integer-underflow](../primitive/integer-underflow.md)-driven
    [out-of-bounds write](../primitive/out-of-bounds-write.md) past that buffer.

The conceptual root cause is an unguarded subtraction of a guest-controlled length, the classic
integer-underflow-to-heap-overflow pattern, crossing the guest→host boundary.

## Walkthrough

!!! warning "Conceptual only"
    High-level model from the STAR Labs advisory and NVD. No exploit, offsets, or gadgets are
    provided.

1. **Craft TX descriptors** (as guest root/admin) with controlled MSS/header/data lengths so the
   accumulated `u16TxPktLen` exceeds `u16MaxPktLen`.
2. **Underflow the size.** `u16MaxPktLen - u16TxPktLen` wraps to a huge value.
3. **Over-read into the host buffer.** The oversized physical read copies far more than the
   fallback buffer holds, writing past it in host memory.
4. **Shape into escape.** The OOB heap write is steered into host control structures to reach
   guest-to-host code execution (CVSS C:H/I:H/A:H, scope changed).

## Detection

!!! note "Host / telemetry signals"
    - **VMM crashes:** repeated VirtualBox faults tied to a guest's E1000 TX activity; collect
      dumps and VBox.log.
    - **Malformed E1000 descriptors:** guests emitting TX descriptor chains with inconsistent
      segment lengths.
    - **EDR:** heap-corruption indicators in the VMM process.

## Mitigation

!!! note "Patch & hardening"
    - **Apply the Oracle patch.** Fixed in VirtualBox **5.2.28 / 6.0.6** (Oracle CPU, April 2019).
    - **Keep VirtualBox current** via Oracle Critical Patch Updates.
    - **Prefer paravirtualized NICs** over the emulated E1000 where possible; only run trusted
      guests.
    - **Least-privilege the VMM** on the host to contain a successful escape.

## References

- [NVD — CVE-2019-2722](https://nvd.nist.gov/vuln/detail/CVE-2019-2722)
- [STAR Labs — Oracle VirtualBox e1000 Integer Underflow (CVE-2019-2722)](https://starlabs.sg/advisories/19/19-2722/)
