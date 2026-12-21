# PixieFail: DHCPv6 DNS Servers option buffer overflow (CVE-2023-45234)

> Quarkslab's heap buffer overflow in TianoCore EDK II's PXE boot client (CVE-2023-45234): when handling a DHCPv6 Advertise/Reply that carries the DNS Servers option, the firmware sizes a pool buffer from the attacker's option length but then `CopyMem`s a fixed 16 bytes per server, overflowing the buffer when the option is undersized.

## Mechanism

!!! note
    A UEFI machine doing **PXE/HTTP boot over IPv6** runs TianoCore EDK II's PXE
    client (`NetworkPkg/UefiPxeBcDxe`) and parses DHCPv6 server replies *before*
    the OS is in control. The trust boundary that breaks is
    **network-to-firmware**: the DHCPv6 server's option bytes are attacker
    controlled on an untrusted/adjacent segment.

    The DHCPv6 **DNS Servers** option (`OPTION_DNS_SERVERS`) carries a list of
    IPv6 addresses, each 16 bytes (`sizeof(EFI_IPv6_ADDRESS) == 0x10`). The
    invariant that must hold: the destination buffer must be large enough for the
    number of addresses actually copied.

    The bug is a **mismatch between allocation size and copy size**. The handler
    `PxeBcHandleDhcp6Offer` (in `NetworkPkg/UefiPxeBcDxe/PxeBcDhcp6.c`) allocates
    a pool buffer **sized by the option's declared length**, but then copies each
    entry with a **fixed** `CopyMem(..., sizeof(EFI_IPv6_ADDRESS))` of 0x10
    bytes. If the server declares an option length that is **not a clean
    multiple of 16 (or shorter than 16)**, the fixed-size copy writes past the
    end of the smaller allocation — a **heap (pool) buffer overflow** (CWE-119,
    CVSS 8.3, attack vector Adjacent), the most severe write primitive in the
    PixieFail set.

## Walkthrough

Conceptual reproduction from the public Quarkslab advisory and Tianocore fix;
the controlled-data overflow is shown illustratively, not as a weaponized chain.

**Reaching the parser.** The target PXE/HTTP-boots over IPv6; the attacker's
DHCPv6 server answers with an Advertise (or Reply) containing a malformed
`OPTION_DNS_SERVERS`.

**The size mismatch.** `PxeBcHandleDhcp6Offer` allocates from the option length
but copies a fixed 16 bytes per address:

??? example "Conceptual shape of the allocation/copy mismatch"
    ```c
    /* OPTION_DNS_SERVERS: declared length 'OptLen' (attacker controlled). */
    buf = AllocatePool(OptLen);              /* sized from the option       */

    for (i = 0; i < num_servers; i++) {
        /* fixed-size copy regardless of how big 'buf' actually is */
        CopyMem(buf + i * sizeof(EFI_IPv6_ADDRESS),
                src  + i * sizeof(EFI_IPv6_ADDRESS),
                sizeof(EFI_IPv6_ADDRESS));   /* always 0x10 bytes           */
    }
    ```
    If `OptLen` is smaller than `num_servers * 0x10` (e.g. the server claims one
    short option but the copy logic walks more, or `OptLen` is not a multiple of
    16), `CopyMem` writes past `buf` — an attacker-influenced pool overflow in
    firmware heap during boot.

**Effect.** Heap corruption during PXE boot, the basis for the
remote-code-execution risk Quarkslab and CERT/CC call out for PixieFail.

!!! warning
    Requires the target to PXE/HTTP-boot over IPv6 and an attacker able to serve
    DHCPv6 on the segment. This summarizes the patched bug and omits a reliable
    RCE chain; the pool-grooming details are not reproduced.

## Detection

- Monitor for **rogue DHCPv6 servers** on the PXE segment and for
  `OPTION_DNS_SERVERS` options whose length is not a multiple of 16.
- Firmware crashes/hangs during IPv6 network boot.

## Mitigation

- Apply the Tianocore EDK II fix (GHSA-hc6x-cw6p-gj7h / bugzilla 4518) and the
  vendor firmware update that validates the option length against the copy size.
- Disable network boot or restrict it to trusted, segmented, authenticated
  networks; serve boot only from controlled DHCPv6 servers.

## References

- [PixieFail: Nine vulnerabilities in Tianocore's EDK II IPv6 network stack — Quarkslab](https://blog.quarkslab.com/pixiefail-nine-vulnerabilities-in-tianocores-edk-ii-ipv6-network-stack.html)
- [Tianocore EDK2 advisory GHSA-hc6x-cw6p-gj7h (NetworkPkg IP stack)](https://github.com/tianocore/edk2/security/advisories/GHSA-hc6x-cw6p-gj7h)
- [VU#132380 — Vulnerabilities in EDK2 NetworkPkg IP stack implementation (CERT/CC)](https://kb.cert.org/vuls/id/132380)
