# Hyper-V vSMB guest-to-host RCE (CVE-2018-0961)
> Hyper-V's vSMB server in the VM worker process fails to properly validate guest-supplied vSMB packet data, letting an authenticated guest corrupt host state and execute code on the host.

## Mechanism

!!! note
    **vSMB** is Hyper-V's mechanism for exposing host file shares to a guest
    (the backing transport for shared/guest VHD and container file access). The
    **vSMB server runs inside the VM worker process (VMWP)** in the root
    partition's userspace — alongside the Plan9FS server, integration
    components, and the synthetic virtual devices — making VMWP a primary
    guest-to-host attack surface (Microsoft's MSRC research describes this
    layout explicitly).

    CVE-2018-0961 is an **input-validation RCE (CWE-20)**: Hyper-V "fails to
    properly validate vSMB packet data." A guest controls the bytes of the vSMB
    request — message types, embedded lengths, offsets, and counts. The violated
    invariant is that every guest-supplied size/offset inside a vSMB packet must
    be validated against the real packet bounds before the host parses, copies,
    or indexes with it. When the host trusts an attacker-chosen field, it
    reads/writes outside intended bounds, corrupting host state in **VMWP
    context** — the foothold for guest-to-host code execution.

    Because the corruption occurs in the host's VMWP, a guest crosses the VM
    isolation boundary into the host. Microsoft assigned scope-changed CVSS
    (`AV:A/AC:M/Au:S/C:C/I:C/A:C`), patched in **May 2018**.

!!! warning
    Conceptual entry. Microsoft did not publish the exact vulnerable parsing
    routine, and there is no verified public PoC. The component (vSMB server in
    VMWP), the CWE-20 vSMB-packet-validation root cause, and the guest-to-host
    RCE impact are the load-bearing public facts. Joe Bialek's Black Hat USA
    2018 Hyper-V research and Microsoft's "Attacking the VM Worker Process"
    writeup describe this VMWP/vSMB attack surface in general terms.

## Walkthrough

??? example "High-level conceptual path (vSMB packet validation)"
    ```text
    Guest (authenticated) ── crafted vSMB packet ──> VMBus ──>
        Hyper-V vSMB server inside VMWP (root partition, userspace)

    vSMB request parsing trusts a guest-controlled length/offset/count
       without full validation against the received packet bounds  (CWE-20)
       -> out-of-bounds read/write or malformed-object handling in VMWP

    Controlled host-side memory corruption -> guest-to-host code execution
       in the VM worker process context
    ```

This is one of a family of 2018-era Hyper-V guest-to-host bugs in VMWP-hosted
components (e.g., the IDE/storage emulator CVE-2018-0959, the Battery emulator
CVE-2018-0888), all reachable from guest-controlled input crossing into the
host worker process.

## Detection

- VMWP crashes/faults on the host correlated to a specific guest's vSMB / shared
  file activity; preserve host userspace crash dumps referencing vSMB parsing.
- Anomalous or malformed vSMB packets from a guest: inconsistent embedded
  lengths/offsets, oversized counts, or unexpected message types.
- Host file-sharing instability isolated to a single tenant; unexpected VMWP
  child processes or memory anomalies via host EDR.

## Mitigation

- Apply the **May 2018** Microsoft security update for **CVE-2018-0961**; the
  fix adds proper validation of vSMB packet data before parsing.
- Affected platforms: Windows 10 (1607/1703/1709/1803) and Windows Server 2016
  with the Hyper-V role; keep hosts patched.
- Defense-in-depth: only expose vSMB/shared file surfaces to trusted guests;
  treat all guest vSMB traffic as untrusted host input.
- VMWP runs hardened (CFG, ACG, CIG, reduced privileges including removal of
  SeImpersonatePrivilege), which constrains post-corruption exploitation but
  does not replace the patch.

## References

- [CVE-2018-0961 — Rapid7 Vulnerability Database](https://www.rapid7.com/db/vulnerabilities/msft-cve-2018-0961/)
- [Attacking the VM Worker Process — Microsoft MSRC](https://www.microsoft.com/en-us/msrc/blog/2019/09/attacking-the-vm-worker-process)
- [Joe Bialek — Black Hat USA 2018 speaker page](https://www.blackhat.com/us-18/speakers/Joe-Bialek.html)
- [CVE-2018-0961 — VulDB entry](https://vuldb.com/?id.117444)
