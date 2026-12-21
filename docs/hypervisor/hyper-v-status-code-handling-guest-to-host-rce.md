# Hyper-V status-code-handling guest-to-host RCE (CVE-2024-49117)
> A low-privileged guest issues crafted requests that Hyper-V mishandles when propagating a status code (CWE-393), letting a tenant cross the VM boundary and execute code on the host root partition.

## Mechanism

!!! note
    Hyper-V exposes a large guest-to-host request surface: VMBus channels,
    synthetic devices served by the VM worker process (VMWP) in the root
    partition, and hypercalls into the hypervisor. Each request path is
    expected to **validate input and faithfully return a status** describing
    whether the operation succeeded, was rejected, or partially completed.

    CVE-2024-49117 maps to **CWE-393 — Return of Wrong Status Code**. The
    conceptual invariant violated is that a failure (rejected request, bad
    length, unmapped resource) must surface a status that the caller treats as
    failure and unwinds cleanly. When a handler returns the *wrong* status —
    e.g., reporting success where the operation actually failed, or masking an
    error path — downstream host code continues as if a buffer/object were
    valid. Continuing past a failure that should have aborted lets a
    guest-controlled condition steer the host into an inconsistent state
    (use of partially-initialized data, a stale or wrong-sized object), which
    is the foothold for memory corruption and ultimately code execution on the
    host.

    Because the mishandled status is observed in **host (root partition)
    context**, a single low-privileged guest user crosses the isolation
    boundary into the shared host — a guest-to-host escape. Microsoft notes the
    same primitive can be turned toward **cross-VM** impact on a shared host.

!!! warning
    This is a conceptual catalogue entry. Microsoft has not published
    function-level internals, and no verified public proof-of-concept exists.
    The CWE-393 classification and guest-to-host RCE impact are the
    load-bearing public facts; exact offsets and the corrupted object are not
    disclosed and are not reproduced here.

## Walkthrough

??? example "High-level conceptual path (from the public advisory)"
    ```text
    Guest (low-priv user) ── crafted request ──> Hyper-V host request handler
       e.g. a VMBus / synthetic-device / hypercall operation

    Host handler hits a failure condition (validation/length/resource)
       but returns the WRONG status code (CWE-393)
         -> caller interprets failure as success / skips error unwind
         -> continues using an object/buffer that should have been rejected

    Inconsistent host state (stale, partially-init, or wrong-size object)
       -> guest-influenced memory corruption in root-partition context
       -> guest-to-host code execution (and/or cross-VM impact)
    ```

Microsoft rated the issue **Critical** (publicly reported CVSS in the 7.0–8.8
range across trackers, vector `AV:L/AC:L/PR:L/UI:N/S:C`). Exploitation requires
an authenticated, low-privileged foothold inside a guest; the **scope change**
(`S:C`) reflects the crossing from guest into the host trust boundary. It was
shipped in the **December 2024** Patch Tuesday.

## Detection

- Host bugchecks or VMWP/root-partition faults correlated to a single guest's
  request activity; triage host kernel/userspace crash dumps that reference
  Hyper-V VMBus or synthetic-device dispatch paths.
- Anomalous or malformed guest-originated VMBus/hypercall traffic, especially
  request streams that repeatedly drive failure conditions in host handlers.
- Repeated instability or unexpected behavior on a shared host isolated to one
  tenant — a hallmark of a tenant probing a host-side request path.
- EDR on the host flagging unexpected child processes or memory anomalies in
  the VM worker process lineage.

## Mitigation

- Apply the **December 2024** Microsoft security update for **CVE-2024-49117**
  (KBs 5048653 / 5048654 / 5048667 / 5048685 per the affected build).
- Affected platforms include Windows 11 22H2/23H2/24H2, Windows Server 2022,
  Server 2022 23H2, and Windows Server 2025 with the Hyper-V role; keep hosts on
  a current servicing baseline.
- Defense-in-depth: treat all guest-originated VMBus/hypercall/device input as
  untrusted; minimize the synthetic-device surface exposed to untrusted tenants;
  isolate untrusted workloads from sensitive ones on shared hosts.
- Compiler/OS hardening already applied to VMWP (CFG, ACG, CIG, reduced
  privileges) raises the cost of converting host-state corruption into reliable
  code execution, but is not a substitute for the patch.

## References

- [CVE-2024-49117 — Microsoft Security Update Guide (MSRC)](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2024-49117)
- [The December 2024 Security Update Review — Zero Day Initiative](https://www.zerodayinitiative.com/blog/2024/12/10/the-december-2024-security-update-review)
- [CVE-2024-49117 — Rapid7 Vulnerability Database](https://www.rapid7.com/db/vulnerabilities/microsoft-windows-cve-2024-49117/)
