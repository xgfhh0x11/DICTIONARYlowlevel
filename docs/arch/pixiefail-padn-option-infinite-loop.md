# PixieFail: PadN option infinite loop (CVE-2023-45233)

> A PadN option with length `0xFE` in an IPv6 Destination Options header makes a
> `UINT8` offset counter wrap to zero, trapping EDK II's option parser in an
> infinite loop — a denial of service that hangs network boot.

## Mechanism

!!! note "An 8-bit offset that wraps instead of advancing"
    `Ip6IsOptionValid()` iterates through IPv6 extension-header options by
    advancing an offset past each option. The offset is stored in a **`UINT8`**,
    and is advanced by:

    ```c
    Offset = (UINT8)(Offset + *(Option + Offset + 1) + 2);
    ```

    For a PadN option (type 1) the length byte at `Option + Offset + 1` is
    attacker-chosen. If it is `0xFE`, then for `Offset == 0` the new value is
    `(UINT8)(0 + 0xFE + 2) = (UINT8)0x100 = 0x00`. The offset never moves; the
    while-loop never terminates. The broken invariant: *"each iteration advances
    the offset by at least one option."* An 8-bit counter cannot represent the
    `+0x100` step, so it silently truncates to no progress.

Vulnerable code: `Ip6IsOptionValid()` in `NetworkPkg/Ip6Dxe/Ip6Option.c`.
Impact: denial of service (the firmware boot hangs indefinitely).

## Walkthrough

Conceptual reproduction (OVMF/QEMU target on the boot link):

```text
1. Target's IPv6 stack processes an inbound packet during PXE boot.
2. Send an IPv6 packet with a Destination Options extension header containing
   a PadN option (type 0x01) whose length byte is 0xFE.
3. Ip6IsOptionValid() computes (UINT8)(0 + 0xFE + 2) == 0 and loops forever.
```

Quarkslab ships `pixiefail-CVE-2023-45233.py`. Expected result: the target's
firmware spins in `Ip6IsOptionValid()` and network boot never completes (hard
hang requiring reset).

## Detection

- A single crafted IPv6 packet causing a boot hang is the symptom; capture
  traffic on the PXE link and look for Destination Options PadN with length
  `0xFE`.

## Mitigation

- Apply the EDK II `NetworkPkg` fix that widens the offset type / validates
  option length so the counter always advances.
- Drop IPv6 extension headers with anomalous PadN options at the network edge.

## References

- [PixieFail: Nine vulnerabilities in Tianocore's EDK II IPv6 network stack — Quarkslab](https://blog.quarkslab.com/pixiefail-nine-vulnerabilities-in-tianocores-edk-ii-ipv6-network-stack.html)
- [quarkslab/pixiefail PoC repository](https://github.com/quarkslab/pixiefail)
