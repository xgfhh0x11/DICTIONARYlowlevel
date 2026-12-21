# Hyper-V guest-to-host RCE (CVE-2020-16891)

> A guest that feeds crafted input to a host-side Hyper-V component reaches code execution in the host — a guest-to-host RCE with CVSS Scope:Changed, the most severe class of Hyper-V escape.

## Mechanism

!!! note "Why the boundary breaks"
    Guest synthetic devices in Hyper-V are backed by **host-side VSPs / parsers**
    in the root partition, reachable over VMBus. CVE-2020-16891 is classed as
    improper input validation (CWE-20): MSRC states Hyper-V "fails to properly
    validate input from an authenticated user on a guest operating system."
    Because the vulnerable code runs in the host, a successful trigger yields
    **code execution in the host** — NVD encodes this with **Scope:Changed**
    (8.8). The related IDs span the same guest-to-host RCE class via different
    root causes: CVE-2020-0910 (CWE-20, network-adjacent), CVE-2024-20700 (race
    condition, CWE-362), CVE-2024-30010 (relative path traversal, CWE-23), and
    **CVE-2024-30017 (heap-based buffer overflow, CWE-122)**. The crossed
    invariant: *guest-supplied input must be fully validated before host-side
    code acts on it.*

## Walkthrough

!!! warning "No public weaponized PoC"
    Microsoft does not publish root-cause detail or reproduction steps for these
    IDs, and no third-party technical writeup was located. The walkthrough is the
    conceptual class-level path; concrete structures/offsets are not invented.

1. An authenticated user in a guest sends crafted input to a host-backed
   synthetic device / parser over VMBus.

2. The host-side handler mis-validates the input, triggering the underlying
   defect — e.g. a heap overflow (CVE-2024-30017), a path-traversal
   (CVE-2024-30010), or a race (CVE-2024-20700).

3. The attacker leverages the corruption/flaw to execute code in the host
   context — a full guest-to-host escape (Scope:Changed).

!!! note "Component note"
    The clearest *public* example of this mechanism is the related vmswitch
    RNDIS-over-VMBus class (e.g. CVE-2021-28476), where the guest's network
    packets are parsed by `vmswitch.sys` in the host root partition. The listed
    CVEs here are not publicly attributed to a specific module by Microsoft.

## Detection

- **Patch/version audit:** Confirm the relevant updates (Oct 2020 for
  CVE-2020-16891; Apr 2020 for CVE-2020-0910; Jan and May 2024 for the 2024 IDs).
- **Host-side:** Crashes or anomalous behavior in host VSP processes correlated
  with a guest's synthetic-device traffic.

## Mitigation

- **Patch:** Apply the corresponding Microsoft security updates — the primary
  mitigation for every ID in this class.
- **Defense in depth:** Restrict untrusted guests on shared hosts; remove
  unneeded synthetic devices to shrink the host-side attack surface.

## References

- [NVD — CVE-2020-16891](https://nvd.nist.gov/vuln/detail/CVE-2020-16891)
- [Rapid7 — CVE-2020-16891](https://www.rapid7.com/db/vulnerabilities/msft-cve-2020-16891/)
- [NVD — CVE-2024-30017](https://nvd.nist.gov/vuln/detail/CVE-2024-30017)
- [NVD — CVE-2024-30010](https://nvd.nist.gov/vuln/detail/CVE-2024-30010)
