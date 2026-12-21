# Imagination GPU Driver Vulnerabilities advisory (PowerVR DDK)

> Conceptual catalogue of the Imagination Technologies PowerVR/Rogue DDK security advisory class — kernel out-of-bounds writes and kernel exceptions from missing bounds checks, exemplified by CVE-2024-23698 (`RGXFWChangeOSidPriority`).

## Mechanism

!!! note "Root cause"
    The PowerVR DDK kernel module (`pvrsrvkm`) exposes a GPU device node
    reachable from the untrusted app sandbox. Several advisory entries share a
    pattern: a user-supplied parameter (e.g. an OSid / priority index) is used
    without a bounds check. In CVE-2024-23698 the function
    `RGXFWChangeOSidPriority` (`rgxfwutils.c`, ref PP-159016) performs a
    kernel-heap **out-of-bounds write** (CWE-787) when the OSid index is out of
    range, enabling local privilege escalation.

The boundary crossed is app→kernel: GPU drivers are a favoured LPE surface
because the device node is directly reachable from sandboxed apps.

## Walkthrough

High-level, from the Imagination advisory and Android bulletin:

1. A local app with access to the PowerVR device node submits an out-of-range
   OSid / priority parameter.
2. The missing bounds check yields a controlled OOB write into kernel heap.
3. The attacker grooms adjacent kernel objects so the overwrite corrupts a
   security-relevant field, building a kernel R/W primitive (see
   `out-of-bounds-write`).
4. Overwrite process credentials to escalate.

## Detection

- Untrusted apps opening PowerVR device nodes and issuing GPU ioctls with
  anomalous OSid / priority arguments.
- Kernel exceptions / oops or KASAN reports in `pvrsrvkm` / PowerVR DDK
  functions; GPU driver crashes correlated to a single non-system app.
- Devices below the relevant Android patch level still running DDK ≤ 23.3.
- Privilege transitions following GPU-driver instability.

## Mitigation

- Update to a fixed DDK (post-23.3) which rejects incorrect user-mode
  parameters; for Android, apply the **2024-06-05** (or later) security patch
  level (CVE-2024-23698, ref A-331239675).
- SELinux to constrain GPU node access; seccomp filtering of GPU ioctls where
  feasible.

## References

- [Imagination GPU Driver Vulnerabilities (Imagination Technologies)](https://www.imaginationtech.com/gpu-driver-vulnerabilities/)
- [NVD — CVE-2024-23698](https://nvd.nist.gov/vuln/detail/cve-2024-23698)
- [Android Security Bulletin — June 2024](https://source.android.com/docs/security/bulletin/2024-06-01)
