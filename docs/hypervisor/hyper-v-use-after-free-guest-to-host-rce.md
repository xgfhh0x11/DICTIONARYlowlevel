# Hyper-V use-after-free guest-to-host RCE (CVE-2024-21407)
> An authenticated guest sends crafted file-operation / I/O requests to virtual hardware resources, triggering a use-after-free (CWE-416) in Hyper-V host code and escaping to code execution on the host.

## Mechanism

!!! note
    Hyper-V serves guest I/O through synthetic-device and file-operation paths
    that flow over VMBus into the host: storage requests, file/share operations,
    and other "hardware resource" requests are unpacked and processed by host
    components (the VM worker process / root-partition drivers). Each such
    request typically allocates, references, and frees host-side objects
    (request descriptors, buffers, channel/handle state) over its lifetime.

    CVE-2024-21407 is a **CWE-416 use-after-free**. The violated invariant is
    object lifetime: an object must not be referenced after it has been freed.
    When a carefully sequenced or malformed series of file-operation / I/O
    requests drives a host handler to **free an object while a dangling
    reference remains** (or to free along an error path and then continue using
    the same descriptor), the host later dereferences freed memory. If the
    attacker can reclaim that freed allocation with controlled content before
    the stale reference is used, the dangling pointer becomes a controlled
    read/write/call primitive in **host context** — the basis for guest-to-host
    code execution.

    Because the freed-then-reused object lives in the **host root partition**,
    the bug crosses the VM isolation boundary: a tenant escapes its guest into
    the shared host.

!!! warning
    Conceptual entry. Microsoft notes that successful exploitation requires the
    attacker to be authenticated **and** to gather information about the target
    environment to craft the request sequence — reflected in the high attack
    complexity (`AC:H`). No verified public PoC is available; exact freed
    structures and offsets are undisclosed and are not reproduced here.

## Walkthrough

??? example "High-level conceptual path (from the public advisory)"
    ```text
    Guest (authenticated user) ── crafted file-operation / I/O requests ──>
        Hyper-V host handler for the virtual hardware resource (over VMBus)

    Request sequence drives a lifetime bug:
       host frees an object (descriptor/buffer/handle state)
         but a stale reference to it survives  (CWE-416)

    Attacker reclaims the freed allocation with controlled data
       -> host dereferences the dangling pointer
       -> controlled read / write / indirect call in host context
       -> guest-to-host code execution on the host server
    ```

Microsoft rated it **Critical**, CVSS **8.1**
(`CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H`), fixed in the **March 2024**
Patch Tuesday. The reliability of turning the UAF into execution depends on
heap-grooming the reclaim of the freed object — non-trivial, hence the high
complexity rating.

## Detection

- Host bugchecks / VMWP faults referencing storage or file-operation dispatch
  paths, correlated to a specific guest's I/O activity; preserve host crash
  dumps for triage.
- Anomalous or malformed guest file-operation / I/O request streams, especially
  bursts that exercise error/teardown paths repeatedly (consistent with racing
  or forcing an object free).
- EDR/host telemetry: unexpected memory anomalies, pool corruption signatures,
  or anomalous child processes in the VM worker process lineage.
- Co-tenant host instability isolated to one VM on a shared host.

## Mitigation

- Apply the **March 2024** Microsoft security update for **CVE-2024-21407**;
  the fix corrects the object-lifetime handling in the affected request path.
- Affected platforms span Windows 10/11 and Windows Server 2012 R2 through 2022
  with the Hyper-V role; keep hosts on a current servicing baseline.
- Defense-in-depth: treat guest-originated file/I/O requests as untrusted; limit
  exposure of high-privilege synthetic-device surfaces to untrusted tenants.
- VMWP hardening (CFG, ACG, CIG, reduced privileges) and kernel pool hardening
  raise the bar for reliable UAF reclaim/exploitation but do not replace the
  patch.

## References

- [CVE-2024-21407 Detail — NVD](https://nvd.nist.gov/vuln/detail/cve-2024-21407)
- [CVE-2024-21407 — Microsoft Security Update Guide (MSRC)](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2024-21407)
- [CVE-2024-21407 — Rapid7 Vulnerability Database](https://www.rapid7.com/db/vulnerabilities/msft-cve-2024-21407/)
- [Microsoft's March 2024 Patch Tuesday Addresses 59 CVEs (CVE-2024-21407) — Tenable](https://www.tenable.com/blog/microsofts-march-2024-patch-tuesday-addresses-59-cves-cve-2024-21407)
