# VMware Workstation/Fusion COM1 serial-port escape

> VMware Workstation/Fusion guest-to-host use-after-free (CVE-2020-3947, VMSA-2020-0004). NOTE: per the primary sources this CVE is a use-after-free in the host `vmnetdhcp` virtual DHCP server, not a serial/COM1 device — the entry is written to the actual vulnerability.

## Mechanism

!!! warning
    The slug/aliases for this entry reference "COM1 serial port", but the cited
    primary sources (ZDI, VMSA-2020-0004) establish that **CVE-2020-3947 is a
    use-after-free in the host `vmnetdhcp` virtual DHCP server**. The content
    below documents the real vulnerability.

!!! note
    `vmnetdhcp` is a host-side service that answers DHCP for guest VMs on
    VMware's virtual networks. The isolation invariant is that host-side
    handling of guest-originated DHCP messages must keep lease bookkeeping
    consistent — no object aliasing that leaves a freed pointer reachable. Per
    ZDI, a malicious sequence of DHCP messages drives `supersede_lease` to free a
    client-identifier (`uid`) buffer that is aliased between a source and a
    destination lease structure, leaving the destination `uid` pointer dangling;
    a later `write_lease` access dereferences that freed pointer. Because
    `vmnetdhcp` runs on the host, the UAF can lead to code execution on the host
    OS — crossing the guest→host boundary over the virtual network.

This is the device/service-emulation memory-safety class; compare the network
service / DMA-reentrancy UAFs in QEMU (see
[QEMU e1000e DMA reentrancy use-after-free](qemu-e1000e-dma-reentrancy-use-after-free.md)).

## Walkthrough

Public reference: ZDI's "CVE-2020-3947: Use-After-Free in the VMware Workstation
DHCP Component" and VMSA-2020-0004. Conceptual reproduction path (illustrative,
from the public writeup — no weaponized chain):

1. From the guest, send a `DHCPDISCOVER`, then a `DHCPRELEASE` for the same lease.
2. Per ZDI, `supersede_lease` (`vmnetdhcp+0x3160`) frees a `uid` buffer that is
   aliased between the source and destination lease structures, leaving the
   destination's `uid` pointer dangling.
3. A subsequent operation reaching `write_lease` (`vmnetdhcp+0x16e0`) accesses the
   freed `uid`, triggering the use-after-free.
4. Reclaiming the freed allocation with controlled content is the path from UAF
   to host code execution.

Expected observable: `vmnetdhcp` crash/restart following an abnormal
`DHCPDISCOVER`→`DHCPRELEASE` sequence from a guest.

!!! warning
    Patched issue documented for the bug class. Conceptual only — no reclaim
    object choice or host layout.

## Detection

- Host-side: `vmnetdhcp` crashes/restarts and heap-corruption telemetry.
- Network-side: abnormal / rapid `DHCPDISCOVER`→`DHCPRELEASE` sequences for the
  same lease from a guest on the VMware virtual network.

## Mitigation

- Apply VMSA-2020-0004: fixed in **VMware Workstation 15.5.2** and **Fusion
  11.5.2** (CVSS 9.3). The patched `supersede_lease` adds a pointer-aliasing
  check and skips the `free` when source/destination `uid` reference the same
  buffer.
- Defense in depth: sandbox / least-privilege the host networking services.

## References

- ZDI, "CVE-2020-3947: Use-After-Free Vulnerability in the VMware Workstation DHCP
  Component",
  <https://www.thezdi.com/blog/2020/4/1/cve-2020-3947-use-after-free-vulnerability-in-the-vmware-workstation-dhcp-component>
- VMSA-2020-0004.1 (Broadcom/VMware Security Advisory),
  <https://support.broadcom.com/web/ecx/support-content-notification/-/external/content/SecurityAdvisories/0/23571>
