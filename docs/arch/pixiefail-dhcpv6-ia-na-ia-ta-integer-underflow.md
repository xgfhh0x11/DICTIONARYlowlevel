# PixieFail: DHCPv6 IA_NA/IA_TA integer underflow (CVE-2023-45229)

> Quarkslab's out-of-bounds read in TianoCore EDK II's DHCPv6 client (CVE-2023-45229): parsing an IA_NA/IA_TA option whose `optlen` is below the structural minimum underflows a subtraction, producing a huge length and an out-of-bounds read while the firmware processes a malicious DHCPv6 Advertise message during PXE boot.

## Mechanism

!!! note
    During **PXE network boot**, UEFI firmware runs a full IP stack
    (TianoCore EDK II `NetworkPkg`) that parses packets *before any OS or
    Secure Boot policy is fully in control*. The trust boundary that breaks is
    **network-to-firmware**: a machine doing PXE/HTTP boot will parse DHCPv6
    replies from whatever answers on the link, so a malicious (or
    on-path/adjacent) DHCPv6 server controls the option bytes.

    DHCPv6 IA_NA and IA_TA options carry a length field (`optlen`) followed by a
    fixed header and then a variable list of sub-options. The parser must compute
    the size of the sub-option region by **subtracting the fixed header size**
    from `optlen`. The invariant that fails: the code never checks that `optlen`
    is **at least as large as the fixed header** before subtracting.

    - For **IA_NA**, the parser subtracts **12** from `optlen` without checking
      `optlen >= 12`.
    - For **IA_TA**, it subtracts **4** without checking `optlen >= 4`.

    When `optlen` is smaller (e.g. 0), the unsigned subtraction **underflows** to
    a very large value (e.g. `0xFFFF`), and the loop that walks the (now
    bogus-length) sub-option region reads far past the buffer — an
    out-of-bounds read / information disclosure. The affected logic is in
    `Dhcp6SeekStsOption` in `NetworkPkg/Dhcp6Dxe/Dhcp6Io.c`.

## Walkthrough

This is a conceptual reproduction path based on the public Quarkslab advisory
and the Tianocore fix; it is a DoS/infoleak primitive, not a weaponized chain.

**Reaching the parser.** Boot a target with PXE/HTTP boot over IPv6 so the EDK II
`Dhcp6Dxe` client solicits and parses a DHCPv6 **Advertise** message from the
attacker-controlled server.

**The vulnerable subtraction.** Inside `Dhcp6SeekStsOption`, processing the
IA_NA/IA_TA option computes the inner-options length from `optlen`:

??? example "Conceptual shape of the missing minimum-length check"
    ```c
    /* Illustrative: the fix adds the bound the original code lacked. */
    /* IA_NA option layout: [option-code][optlen][IAID(4)][T1(4)][T2(4)][sub-options...] */
    UINT16 optlen = NTOHS(option->OpLen);

    /* MISSING in vulnerable code: if (optlen < 12) -> reject (IA_NA) */
    inner_len = optlen - 12;          /* underflows to ~0xFFFF if optlen < 12 */

    /* walk 'inner_len' bytes of sub-options -> reads out of bounds */
    Dhcp6SeekInnerOptionSafe(..., inner_len, ...);
    ```
    For IA_TA the constant is 4 instead of 12. With `optlen = 0`, `inner_len`
    becomes a 16-bit underflow and the sub-option walk runs off the end of the
    packet buffer.

**Effect.** The OOB read leaks adjacent firmware memory / crashes the boot
(CWE-125, CVSS 6.5, attack vector Adjacent). Quarkslab published a
proof-of-concept (`pixiefail-CVE-2023-45229.py`) that crafts the malicious
Advertise.

!!! warning
    This requires the target to PXE/HTTP-boot and an attacker able to answer
    DHCPv6 on the segment (adjacent network). The walkthrough is the patched,
    public bug; it omits any reliable exfiltration chain.

## Detection

- Monitor for **rogue DHCPv6 servers** answering Solicit/Information-Request on
  the PXE network segment, and for IA_NA/IA_TA options with undersized `optlen`.
- Firmware/boot logs showing crashes or hangs in the DHCPv6 client during
  network boot.

## Mitigation

- Apply the Tianocore EDK II fix (advisory GHSA-hc6x-cw6p-gj7h / bugzilla 4518)
  and the corresponding vendor firmware update that adds the `optlen` minimum
  checks.
- Disable PXE/network boot, or restrict it to trusted, authenticated, segmented
  networks (e.g. 802.1X, dedicated provisioning VLAN).
- Prefer signed/HTTPS boot images and constrain who can serve DHCPv6.

## References

- [PixieFail: Nine vulnerabilities in Tianocore's EDK II IPv6 network stack — Quarkslab](https://blog.quarkslab.com/pixiefail-nine-vulnerabilities-in-tianocores-edk-ii-ipv6-network-stack.html)
- [Tianocore EDK2 advisory GHSA-hc6x-cw6p-gj7h (NetworkPkg IP stack)](https://github.com/tianocore/edk2/security/advisories/GHSA-hc6x-cw6p-gj7h)
- [VU#132380 — Vulnerabilities in EDK2 NetworkPkg IP stack implementation (CERT/CC)](https://kb.cert.org/vuls/id/132380)
- [quarkslab/pixiefail PoC — CVE-2023-45229](https://github.com/quarkslab/pixiefail/blob/main/pixiefail-CVE-2023-45229.py)
