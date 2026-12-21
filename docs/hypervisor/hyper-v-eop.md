# Hyper-V EoP (CVE-2022-21901)

> A class of Hyper-V elevation-of-privilege bugs in which guest-reachable or partition-boundary state is mishandled, letting an attacker gain privileges that cross the Hyper-V isolation boundary (CVSS Scope:Changed).

## Mechanism

!!! note "Why the boundary breaks"
    Hyper-V isolates guest **partitions** from each other and from the **root
    (parent) partition** via the hypervisor (`hvix64`) and its host-side
    services. An *elevation-of-privilege* bug here lets code in one security
    authority (a guest, or a low-privileged context) act with privileges of
    another. CVE-2022-21901 is in the **hypervisor itself**, and Microsoft's FAQ
    frames it as a guest-to-guest interaction; MSRC scores it **9.0 with
    Scope:Changed**, the formal encoding that exploitation "leaves the
    originating VM's security authority." The related IDs cover the same class
    through different root causes: CVE-2020-1080 (improper memory-object
    handling, a primitive), **CVE-2023-36408 (heap-based buffer overflow,
    CWE-122)**, **CVE-2024-38127 (buffer over-read, CWE-126)**, and
    **CVE-2025-54115 (race condition, CWE-362)**. The crossed invariant in each
    case: *a partition (or low-privileged context) must not be able to corrupt or
    race host/hypervisor state into granting it higher privilege.*

## Walkthrough

!!! warning "No public weaponized PoC"
    Microsoft does not publish per-CVE root-cause detail or reproduction steps
    for these, and no third-party technical writeup was located. The walkthrough
    is therefore the **conceptual** path established by the NVD CWE class for
    each ID; concrete offsets/structures are intentionally not invented.

1. An attacker runs code in a low-privileged context — a guest partition, or an
   unprivileged process — that can reach the affected hypervisor/host code path.

2. It supplies input or schedules operations that trigger the underlying defect:
   a heap overflow (CVE-2023-36408), an over-read (CVE-2024-38127), or a race
   window (CVE-2025-54115).

3. Corrupting/leaking the targeted state lets the attacker elevate across the
   partition boundary — the EoP outcome MSRC flags with Scope:Changed.

## Detection

- **Patch/version audit:** Confirm the relevant Patch-Tuesday updates are
  applied (Jan 2022 for CVE-2022-21901, Nov 2023 for CVE-2023-36408, Aug 2024
  for CVE-2024-38127, Sep 2025 for CVE-2025-54115).
- **Host integrity:** Hypervisor/root-partition crashes or anomalous
  cross-partition behaviour are the observable signals; full root-cause
  telemetry is not public.

## Mitigation

- **Patch:** Apply the corresponding Microsoft security updates — this is the
  primary mitigation for all IDs in this class.
- **Defense in depth:** Keep Virtualization-Based Security / hypervisor-enforced
  integrity enabled and minimize untrusted code in guests sharing a host.

## References

- [NVD — CVE-2022-21901](https://nvd.nist.gov/vuln/detail/CVE-2022-21901)
- [NVD — CVE-2023-36408](https://nvd.nist.gov/vuln/detail/CVE-2023-36408)
- [NVD — CVE-2024-38127](https://nvd.nist.gov/vuln/detail/CVE-2024-38127)
- [Tenable — CVE-2022-21901](https://www.tenable.com/cve/CVE-2022-21901)
