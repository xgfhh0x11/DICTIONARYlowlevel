# PixieFail: DHCPv6 proxy Server ID buffer overflow (CVE-2023-45235)

> A malicious DHCPv6 *proxy* `Advertise` message with an oversized Server ID
> (DUID) option overflows a fixed 1024-byte pool buffer in EDK II's PXE client,
> giving remote code execution during IPv6 network boot.

## Mechanism

!!! note "Trusting a remote length field as a copy size"
    The UEFI PXE base-code driver collects DHCPv6 options into a fixed-size
    structure `EFI_PXE_BASE_CODE_DHCPV6_PACKET`, whose `DhcpOptions` buffer is
    **1024 bytes**. When the proxy `Advertise` path copies the Server ID option,
    it reads the option's length field (`OpLen`) — a value **fully controlled by
    the remote DHCPv6 server** — and uses it directly as the copy length:

    ```c
    OpLen = NTOHS(((EFI_DHCP6_PACKET_OPTION *)Option)->OpLen);
    CopyMem(DiscoverOpt, Option, OpLen + 4);   // no bound vs. 1024
    ```

    Because nothing checks `OpLen` against the destination size, a Server ID
    longer than 1024 bytes writes past `DhcpOptions`, corrupting adjacent pool
    memory. The invariant that breaks is *"network-supplied option length is
    bounded by the receive buffer"* — it never was.

The vulnerable function is `PxeBcRequestBootService()` in
`NetworkPkg/UefiPxeBcDxe/PxeBcDhcp6.c`. The attacker is any host able to answer
PXE/DHCPv6 on the boot network (a rogue DHCPv6 proxy). CVSS 8.3.

## Walkthrough

This is a network-boot path, so the "trigger" is a crafted on-wire packet, not a
local command. Conceptual reproduction against an OVMF/QEMU target:

```text
1. Boot the target into IPv6 PXE (PlatformBootManager -> PXEv6).
2. Stand up a rogue DHCPv6 proxy on the link.
3. Answer the client SOLICIT with an Advertise whose Server ID (DUID, option 2)
   option length OpLen > 0x400 (e.g. 0x800 bytes of attacker data).
4. PxeBcRequestBootService() CopyMem()s OpLen+4 bytes into the 1024-byte
   DhcpOptions buffer -> pool overflow.
```

Quarkslab's PoC repo ships `pixiefail-CVE-2023-45235.py`, which forges the
oversized proxy `Advertise`. Expected result on an unpatched build: pool
corruption / firmware crash, and on a controlled heap, hijacked control flow in
the DXE network stack (pre-OS, pre-ExitBootServices).

!!! warning
    This executes **before** the OS and before Secure Boot hands off, so a
    successful overflow runs with full firmware privilege. Only reproduce in an
    isolated lab VM.

## Detection

- PXE/DHCPv6 should only be served by trusted infrastructure; a second DHCPv6
  responder on the boot VLAN is the primary indicator.
- Inspect captured DHCPv6 `Advertise` frames for Server ID (option 2) lengths
  exceeding sane DUID sizes (DUIDs are normally < 130 bytes).

## Mitigation

- Apply the EDK II `NetworkPkg` fix (validate `OpLen` against the destination
  buffer before `CopyMem`).
- Where network boot is unneeded, disable PXE/IPv6 boot in firmware setup.
- Segregate the provisioning network and authenticate DHCP infrastructure.

## References

- [PixieFail: Nine vulnerabilities in Tianocore's EDK II IPv6 network stack — Quarkslab](https://blog.quarkslab.com/pixiefail-nine-vulnerabilities-in-tianocores-edk-ii-ipv6-network-stack.html)
- [quarkslab/pixiefail PoC repository](https://github.com/quarkslab/pixiefail)
