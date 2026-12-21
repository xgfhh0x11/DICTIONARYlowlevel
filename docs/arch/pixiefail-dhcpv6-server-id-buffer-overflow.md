# PixieFail: DHCPv6 Server ID buffer overflow (CVE-2023-45230)

> EDK II's DHCPv6 *client* appends an attacker-controlled, oversized Server ID
> (DUID) option into a request packet without bounding its length, overflowing
> the request buffer during IPv6 network boot.

## Mechanism

!!! note "Server-controlled DUID copied into a sized request packet"
    When the DHCPv6 client builds its `Request` message, it must echo back the
    Server ID (DUID) it received in the server's `Advertise`. The request packet
    is allocated as `DHCP6_BASE_PACKET_SIZE` (1024 bytes) plus option lengths,
    but the Server ID option is **fully trusted, with no sanity check** on its
    `Length`:

    ```c
    Cursor = Dhcp6AppendOption(Cursor, HTONS(Dhcp6OptServerId),
                               ServerId->Length, ServerId->Duid);
    ```

    A malicious server returns a DUID far larger than the buffer can hold, so the
    append writes past `Packet->Dhcp6.Option`, corrupting the pool. The broken
    invariant: *"the echoed Server ID fits within the allocated request packet."*

The vulnerable function is `Dhcp6SendRequestMsg()` in
`NetworkPkg/Dhcp6Dxe/Dhcp6Io.c`. CVSS 8.3. This is the core DHCPv6 client path;
CVE-2023-45235 is the related PXE *proxy* `Advertise` variant.

## Walkthrough

Conceptual reproduction (network-boot path, OVMF/QEMU target):

```text
1. Target performs IPv6 DHCPv6 during PXE boot (SOLICIT -> ADVERTISE -> REQUEST).
2. Rogue DHCPv6 server replies to SOLICIT with an Advertise whose Server ID
   (option 2 / DUID) has Length far larger than 1024 bytes.
3. The client must echo that Server ID in its REQUEST. Dhcp6SendRequestMsg()
   appends ServerId->Length bytes into the 1024-byte request packet -> overflow.
```

Quarkslab's PoC `pixiefail-CVE-2023-45230.py` forges the oversized DUID.
Expected result on an unpatched build: heap/pool corruption in the DXE network
stack, firmware crash, and potential control-flow hijack (pre-OS).

!!! warning
    Runs in the firmware (DXE) before Secure Boot completes; a controlled
    overflow executes with full platform privilege. Lab VM only.

## Detection

- A rogue DHCPv6 responder on the PXE VLAN is the primary signal.
- Flag DHCPv6 `Advertise` frames carrying Server ID (option 2) lengths beyond
  normal DUID sizes (< ~130 bytes).

## Mitigation

- Apply the EDK II `NetworkPkg` patch that bounds `ServerId->Length` against the
  request buffer.
- Disable PXE/IPv6 boot when unused; authenticate and segregate the DHCP
  infrastructure.

## References

- [PixieFail: Nine vulnerabilities in Tianocore's EDK II IPv6 network stack — Quarkslab](https://blog.quarkslab.com/pixiefail-nine-vulnerabilities-in-tianocores-edk-ii-ipv6-network-stack.html)
- [quarkslab/pixiefail PoC repository](https://github.com/quarkslab/pixiefail)
