# VMware ESXi OpenSLP heap-overflow remote RCE (ESXiArgs)

> A network-reachable heap overflow (CVE-2021-21974) in the OpenSLP service bundled with VMware ESXi: a malicious SLP message on TCP/UDP 427 overflows a host heap buffer, yielding remote code execution on the hypervisor — the bug mass-exploited by the ESXiArgs ransomware campaign.

## Mechanism

!!! note
    ESXi exposes the Service Location Protocol (SLP) directory/agent on port 427
    through an embedded OpenSLP daemon (`slpd`) that runs in the host management
    domain, *outside* any guest. SLP messages are length-prefixed wire structures.
    The isolation-relevant invariant is that the daemon must validate every
    attacker-supplied length field against the size of the heap buffer it parses
    into before copying. CVE-2021-21974 is a classic **CWE-787 out-of-bounds
    write**: a crafted SLP message carries an oversized length that the service
    trusts, so the copy writes past the allocated heap chunk into adjacent host
    heap metadata/objects. Because `slpd` is a host-side network service (not a
    guest device backend), the boundary crossed here is **network attacker → host
    hypervisor**, not guest → host. An attacker on the same network segment with
    access to port 427 needs no credentials.

This is the SLP-parsing analogue of other length-field memory-safety failures in
device/protocol backends; compare the guest-side device-emulation pattern in
[VMware vmxnet3 integer overflow](vmware-vmxnet3-integer-overflow-host-code-execution.md).

## Walkthrough

Public, patched issue (VMSA-2021-0002). Conceptual reproduction path from the
cited advisories — no weaponized exploit:

1. Identify an ESXi host with the SLP service reachable:
   ```
   nmap -p 427 -sV <esxi-host>          # 427/tcp open  svrloc
   ```
2. The legitimate protocol uses SLP attribute/service-request PDUs whose headers
   declare string and list lengths.
3. A malicious PDU declares a length larger than the data the daemon allocated
   space for; the unchecked copy overflows the heap chunk in `slpd`.
4. Heap grooming of subsequent SLP allocations shapes adjacent objects so the
   overflow corrupts a control structure, steering execution in the host service.

Observable on a non-exploit attempt: `slpd` crash / watchdog restart correlated
with anomalous 427 traffic. In the ESXiArgs campaign the post-exploitation step
encrypted VM files (`.vmdk`, `.vmx`) on datastores.

!!! warning
    Historical, patched vulnerability documented for the bug class. No exploit
    geometry or shellcode is provided.

## Detection

- Network: unexpected inbound connections to 427/tcp(udp); IDS signatures for
  oversized SLP length fields (vendors shipped ESXiArgs/CVE-2021-21974 rules).
- Host: `slpd` crashes/restarts; creation of ransomware artifacts
  (`encrypt`, `.args`, ransom notes) on datastores during the ESXiArgs wave.

## Mitigation

- Apply the patched builds: ESXi 7.0 `ESXi70U1c-17325551`, 6.7
  `ESXi670-202102401-SG`, 6.5 `ESXi650-202102101-SG` (VMSA-2021-0002).
- Workaround where patching is delayed: disable the SLP service on ESXi
  (`/etc/init.d/slpd stop`, set policy off) and firewall port 427.
- Restrict the management network so 427 is never exposed to untrusted segments.

## References

- [Rapid7: OpenSLP heap-overflow vulnerability (VMSA-2021-0002 / CVE-2021-21974)](https://www.rapid7.com/db/vulnerabilities/vmsa-2021-0002-cve-2021-21974/)
- [Gatewatcher: CVE-2021-21974 VMware ESXi OpenSLP heap-overflow](https://www.gatewatcher.com/en/lab/cve-2021-21974-vmware-esxi-open-slp-heap-overflow-vulnerability/)
