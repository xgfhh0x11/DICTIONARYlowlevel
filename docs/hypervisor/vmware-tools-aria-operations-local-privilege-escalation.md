# VMware Tools/Aria Operations local privilege escalation (CVE-2025-41244)

> An untrusted-search-path flaw in Aria Operations' SDMP service-discovery script lets a non-admin local user run a planted binary as root inside the VM.

## Mechanism

!!! note "The invariant that is crossed"
    When Aria Operations manages a VM with VMware Tools and SDMP (service
    discovery) enabled, a discovery script (`get-versions.sh`) locates service
    binaries and executes them with elevated privilege to read their versions.
    The boundary protected is **unprivileged local user → root, within the VM**.
    CVE-2025-41244 is an untrusted-search-path / CWE-426 weakness: the script
    uses overly broad matching to find candidate binaries, so a path the
    unprivileged user can write to (e.g. a binary placed under a world-writable
    directory) gets selected and executed by the privileged discovery process.
    Because the privileged context runs the attacker-chosen file, the attacker
    gains root. The violated invariant is that a privileged process must only
    execute trusted, non-attacker-controlled binaries.

Rated Important (CVSS 7.8). Broadcom reported suspected in-the-wild exploitation
attributed publicly to UNC5174.

## Walkthrough

High-level, from the Broadcom advisory and public write-ups (e.g. NVISO):

1. As a non-administrative user inside a managed VM, place a malicious
   executable where the over-broad discovery regex will match it (public reports
   cite a path such as a writable temp location named to look like a service).
2. Wait for / trigger the SDMP service-discovery run, which invokes
   `get-versions.sh`.
3. The privileged discovery process matches and executes the attacker's binary,
   running it as root — full local privilege escalation in the VM.

Exact regexes / payloads are not reproduced.

## Detection

- Unusual child processes spawned by `vmtoolsd` or `get-versions.sh`,
  especially binaries from writable/temp directories.
- Leftover script artifacts under `/tmp/VMware-SDMP-Scripts-{UUID}/`.
- Execution of binaries from world-writable paths with root EUID; EDR
  parent/child anomalies rooted at the Tools/SDMP discovery flow.

## Mitigation

- Patch: VMware Tools 12.5.4 / 13.0.5 and later (11.x is affected — upgrade);
  Aria Operations prior to 8.18.5 is affected. See the Broadcom advisory and KB.
- Where patching lags, disable SDMP/service discovery management for sensitive
  VMs.
- Harden writable paths; restrict who can create files in directories the
  discovery script searches.

## References

- [Broadcom advisory: CVE-2025-41244](https://support.broadcom.com/web/ecx/support-content-notification/-/external/content/SecurityAdvisories/0/36149)
- [Broadcom KB 417108: addressing CVE-2025-41244](https://knowledge.broadcom.com/external/article/417108/how-to-address-the-vmwaretools-vulnerabi.html)
- [NVISO: "You name it, VMware elevates it (CVE-2025-41244)"](https://blog.nviso.eu/2025/09/29/you-name-it-vmware-elevates-it-cve-2025-41244/)
