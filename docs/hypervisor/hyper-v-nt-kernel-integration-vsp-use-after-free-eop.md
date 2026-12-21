# Hyper-V NT Kernel Integration VSP use-after-free EoP, exploited (CVE-2025-21334)
> A local low-privileged process abuses a use-after-free in the Hyper-V NT Kernel Integration VSP (the `vkrnlintvsp.sys` virtualization-stack component) to execute code with SYSTEM privileges; exploited in the wild and listed in CISA KEV (CVE-2025-21334, sibling of CVE-2025-21333 and CVE-2025-21335).

## Mechanism

!!! note "Bug class / invariant"
    Hyper-V splits a guest's "enlightened" kernel from host-side helpers. The
    **Virtualization Service Provider (VSP)** components run on the host/root
    side and service requests from the **Virtualization Service Consumer (VSC)**
    in the guest, typically over VMBus. The *NT Kernel Integration VSP*
    (`vkrnlintvsp.sys`) is the host-side piece that integrates a Hyper-V-isolated
    workload with the NT kernel.

    The broken invariant is **object lifetime**: a kernel object reachable from
    a guest/VSC-controlled request is *freed* while another code path still holds
    and later dereferences a pointer to it. Because the lifetime of the object is
    not correctly bound to all of its references (a classic
    [use-after-free](../primitive/use-after-free.md)), a low-privileged local
    actor that drives the request sequence can cause a stale pointer to be reused
    after the backing memory has been released — and potentially reclaimed with
    attacker-influenced contents.

    The privilege boundary is crossed because the freed-and-reused object lives
    in a **kernel-mode, SYSTEM-context** component. Controlling the contents that
    land in the reclaimed allocation lets the attacker steer a kernel
    dereference/dispatch, converting a memory-safety bug into arbitrary
    code execution at SYSTEM. This is an **elevation of privilege** (local
    user -> SYSTEM), not a guest-to-host escape: CVSS vector is local
    (`AV:L`, `PR:L`, no UI), CVSS 7.8.

!!! warning
    Microsoft flagged CVE-2025-21334 (and CVE-2025-21335) as **exploited in the
    wild** at release, and CISA added it to the Known Exploited Vulnerabilities
    catalog. CVE-2025-21333 is the buffer-overflow sibling in the same component.

## Walkthrough

High-level, conceptual reproduction inferred from the public advisory class
(use-after-free in a VSP servicing guest-side requests). No offsets, struct
fields, or reclaim primitives are given here.

??? example "Conceptual flow (from public advisory description)"
    ```text
    1. A low-privileged local process interacts with the NT Kernel Integration
       VSP surface exposed by vkrnlintvsp.sys (the host-side servicing path for
       an isolated/enlightened workload).

    2. A request sequence drives the VSP to FREE a kernel object while another
       in-flight operation still references it (lifetime/refcount invariant
       violated) -> dangling kernel pointer.

    3. The attacker arranges for the freed allocation to be RECLAIMED with
       content they influence (heap grooming), so the stale pointer now points
       at attacker-shaped data.

    4. The VSP DEREFERENCES the stale pointer (e.g. a callback/handle field),
       transferring control or a write under attacker influence in
       kernel/SYSTEM context -> SYSTEM-level code execution.
    ```

Result on a vulnerable, unpatched host: a local non-admin process gains SYSTEM.
Affected: Windows 10 (21H2/22H2), Windows 11 (22H2/23H2/24H2), Windows Server
2022 and 2025.

## Detection

- EDR/kernel telemetry: unexpected SYSTEM-privileged token assignment or process
  spawning that originates from a low-privileged user session interacting with
  Hyper-V virtualization-stack components.
- Driver-load and crash signals around `vkrnlintvsp.sys`; Windows Error Reporting
  / bugcheck clusters in the virtualization stack can indicate failed UAF
  attempts (heap corruption, bad pointer dereference in kernel).
- Behavioral: a process that does not normally use Hyper-V/VSC interfaces
  suddenly issuing dense, repeated VSP/VMBus requests (grooming/race patterns).
- Hunt for exploitation indicators tied to the in-the-wild campaign; correlate
  with CISA KEV remediation timelines.

## Mitigation

- **Apply the January 2025 cumulative update** that fixes CVE-2025-21333/21334/
  21335. This is the primary remediation; the patch corrects the object-lifetime
  handling in the NT Kernel Integration VSP.
- Because exploitation is local, enforce least privilege: restrict and monitor
  interactive/low-priv local access on Hyper-V hosts; segment management planes.
- Defense-in-depth already present in modern Windows kernels (kernel pool
  hardening, KASLR, kCFG/CFG-style control-flow checks, HVCI) raises exploitation
  cost but does **not** substitute for the patch against an in-the-wild UAF.

## References

- [MSRC — CVE-2025-21334: Windows Hyper-V NT Kernel Integration VSP Elevation of Privilege Vulnerability](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2025-21334)
- [Help Net Security — Microsoft fixes actively exploited Windows Hyper-V zero-day flaws (CVE-2025-21333/21334/21335)](https://www.helpnetsecurity.com/2025/01/14/january-2025-patch-tuesday-microsoft-hyper-v-zero-day-cve-2025-21333-cve-2025-21334-cve-2025-21335/)
- [SentinelOne — CVE-2025-21334 vulnerability database entry](https://www.sentinelone.com/vulnerability-database/cve-2025-21334/)
- [The Register — Microsoft fixes exploited Hyper-V privilege escalation flaws](https://www.theregister.com/2025/01/15/patch_tuesday_january_2025/)
