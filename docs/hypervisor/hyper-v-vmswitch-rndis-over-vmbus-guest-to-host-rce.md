# Hyper-V vmswitch RNDIS-over-VMBus guest-to-host RCE (CVE-2022-23257)
> A guest's synthetic NIC sends crafted RNDIS messages encapsulated in NVSP packets over VMBus; vmswitch.sys mishandles them in the host kernel, yielding guest-to-host remote code execution.

## Mechanism

!!! note
    `vmswitch.sys` is Hyper-V's virtual-switch driver, running in the **host
    kernel**. A guest's synthetic NIC (netvsc VSC) talks to the host networking
    VSP over **VMBus** using **NVSP** (Net VSP) packets. Some NVSP packet types
    — notably the RNDIS-carrying type — encapsulate **RNDIS** (Remote NDIS)
    messages: SET/QUERY OID requests, packet messages, and control messages that
    configure or drive the virtual adapter.

    The host must parse these guest-supplied RNDIS/NVSP structures defensively:
    validate lengths, offsets, and message-type fields before indexing into or
    copying from the guest buffer. CVE-2022-23257 is a **memory-corruption RCE**
    in this RNDIS-over-VMBus parsing/dispatch path. The conceptual invariant is
    that every length/offset the guest supplies inside an RNDIS message must be
    bounds-checked against the actual received buffer before use; when the host
    trusts a guest-controlled size/offset, it reads or writes outside the
    intended bounds in **host kernel context**.

    Because the corrupted state is in the host's `vmswitch.sys`, a single guest
    crosses the VM isolation boundary into the shared host — a guest-to-host
    escape. Microsoft assigned scope-changed CVSS **8.8**
    (`AV:L/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H`).

!!! warning
    Conceptual entry. Microsoft did not publish the exact vulnerable function or
    field, and no verified public PoC for CVE-2022-23257 is available. The
    component (`vmswitch.sys`), the RNDIS-over-VMBus/NVSP attack surface, and the
    guest-to-host RCE impact are the load-bearing public facts. This shares an
    attack surface with the earlier `vmswitch` OID-request bug (CVE-2021-28476)
    but is a distinct CVE.

## Walkthrough

??? example "High-level conceptual path (RNDIS-over-VMBus surface)"
    ```text
    Guest (modified netvsc): emit an NVSP packet carrying an RNDIS message
       e.g. NVSP_MSG1_TYPE_SEND_RNDIS_PKT  (RNDIS encapsulated in NVSP)

    VMBus delivers the packet to host vmswitch.sys (host kernel)
       -> NVSP dispatch parses the encapsulated RNDIS message
          (SET/QUERY OID / packet / control)
       -> a guest-controlled length/offset inside the RNDIS message is
          trusted without full bounds validation
       -> out-of-bounds read or write in host-kernel context

    Controlled host-kernel corruption -> guest-to-host code execution
    ```

The same NVSP/RNDIS surface has historically produced both DoS (host bugcheck)
and RCE class bugs. Microsoft rated CVE-2022-23257 Critical and shipped the fix
in the **April 2022** Patch Tuesday, distinct from the sibling Hyper-V CVEs
(CVE-2022-22008/22009/24537) patched the same month.

## Detection

- Host bugchecks originating in `vmswitch.sys` correlated to one guest's network
  activity; collect and triage host kernel crash dumps referencing NVSP/RNDIS
  dispatch.
- Anomalous synthetic-NIC traffic: malformed RNDIS messages, inconsistent
  length/offset fields, or RNDIS control/OID messages a guest should not emit.
- Repeated host network-stack instability isolated to a single tenant on a
  shared Hyper-V host.

## Mitigation

- Apply the **April 2022** Microsoft security update for **CVE-2022-23257**; the
  fix hardens RNDIS/NVSP parsing so guest-supplied lengths/offsets are validated
  before use.
- Keep Hyper-V hosts on a patched servicing baseline; affected platforms span
  Windows 10/11 and Windows Server editions with the Hyper-V role.
- Defense-in-depth: treat guest synthetic-NIC traffic as untrusted host-kernel
  input; segregate untrusted tenants on shared hosts.
- Kernel hardening (pool integrity, CFG/kCFG, NX) raises exploitation cost but
  is not a substitute for the patch.

## References

- [CVE-2022-23257 Detail — NVD](https://nvd.nist.gov/vuln/detail/cve-2022-23257)
- [CVE-2022-23257 — Microsoft Security Update Guide (MSRC)](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2022-23257)
- [CVE-2022-23257 — GitHub Advisory Database (GHSA-hr7f-gcqx-fq4v)](https://github.com/advisories/GHSA-hr7f-gcqx-fq4v)
- [CVE-2022-23257 — Rapid7 Vulnerability Database](https://www.rapid7.com/db/vulnerabilities/msft-cve-2022-23257/)
