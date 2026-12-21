# Hyper-V elevation of privilege (in-the-wild zero-day)

> CVE-2024-38080: an integer overflow in the Hyper-V `Vid.sys` Exo-broker IOCTL path that lets a local user elevate to SYSTEM. Patched July 2024 and exploited in the wild as the first known Hyper-V zero-day.

## Mechanism

!!! note "Bug class and boundary"
    **Component:** the Virtualization Infrastructure Driver (`Vid.sys`), the kernel-mode driver that brokers requests between the user-mode VM Worker Process (`vmwp.exe`) and the hypervisor (`hvix64.exe`). The vulnerable handler is `VidExoBrokerIoctlReceive`, reached through the `\Device\VidExo` device object (per the public 1-day analysis).

    **Trust boundary:** unprivileged/low-privileged **user-mode → kernel (SYSTEM)** on the host. The "Exo" broker mechanism is part of Hyper-V's partition-management plumbing, so a local authenticated actor with a handle to the device can drive the IOCTL surface. Microsoft classifies it as a local Elevation of Privilege (CVSS 7.8, CWE-190 Integer Overflow). It does **not** require a full guest-to-host escape to reach SYSTEM on the host; the kernel attack surface is reachable locally.

    **Vuln class:** integer overflow / wraparound (CWE-190) in a size calculation. The overflowed size bypasses a length check, leading to out-of-bounds writes in the non-paged pool — a classic "bad arithmetic feeds a `memmove`" kernel pool corruption. Microsoft states it was **exploited in the wild**; it is listed in CISA's Known Exploited Vulnerabilities catalog, making it the first Hyper-V bug confirmed exploited as a zero-day.

## Walkthrough

Conceptual reproduction path, from the public hackyboiz/pwndorei 1-day write-up (against a *patched, already-disclosed* build — illustrative only):

1. A local process opens a handle to the Exo broker device and issues the receive IOCTL (`0x22128C`, `VidExoBrokerIoctlReceive`; the paired send is `0x221288`).
2. The handler computes an output size from attacker-influenced fields in the request structure: a per-handle term plus a data-length term.
3. Both arithmetic steps can wrap a 32/64-bit size, so the *computed* size becomes small while the *intended* copy is large.
4. The undersized result passes the length check against the caller's output length, and the subsequent copy / object-duplication writes past the allocation in pool.

!!! warning "Illustrative only"
    The fragment below is a representative reconstruction of the *arithmetic shape* from the public decompilation. It is not a working exploit and omits the surrounding IOCTL setup, spray, and corruption-to-control steps. Treat exact field names/offsets as unverified beyond the cited write-up's specific driver build.

??? example "Representative size-calculation shape (illustrative)"
    ```c
    // Pre-patch (conceptual, from public 1-day analysis of Vid.sys 10.0.22621.3672)
    // NumHandles and DataLen are taken from the request structure.
    size_t v12 = 8 * Source->NumHandles + 16;   // [overflow #1] if NumHandles >= 0x1ffffffe
    size_t v13 = Source->DataLen + v12;          // [overflow #2] wraps again
    if (v13 <= OutputLen) {                       // wrapped-small size passes the check
        memmove(dst, src, /* large intended length */); // OOB write in non-paged pool
        ObDuplicateObject(...);                   // further OOB writes
    }
    ```

5. **What the patch changed (10.0.22621.3880):** Microsoft added explicit overflow guards before the buffer operations — rejecting the request when the multiplication result exceeds a 32-bit bound (`v15 > 0xFFFFFFFF` / `>= 0xFFFFFFF0`) and when the addition wraps (`TotalLength < v16`). Both checks fail the request before any copy runs.

## Detection

- **Patch state:** confirm the July 2024 cumulative update is installed (`Vid.sys` >= 10.0.22621.3880 on 22H2/23H2). Audit `winver`/`Get-HotFix` for the relevant KB (see Mitigation).
- **Behavioral:** unexpected host bugchecks or pool-corruption crashes (`!analyze` showing corruption near non-paged pool) on Hyper-V hosts can indicate failed/partial exploitation. Collect and triage host crash dumps.
- **Telemetry:** EDR alerting on unusual local processes opening `\Device\VidExo` / issuing Hyper-V VID IOCTLs from non-virtualization-management processes. On a normal host, only Hyper-V components should touch this device.
- Because exploitation is local-to-SYSTEM, correlate with initial-access detections: a foothold process pivoting to Hyper-V IOCTLs shortly before SYSTEM-level activity.

## Mitigation

- **Apply the July 2024 security update.** This is the authoritative fix. Affected: Windows 11 (21H2/22H2/23H2) and Windows Server 2022. Public KBs include **KB5040431, KB5040437, KB5040438, KB5040442** (per Rapid7/Wiz). Prioritize Hyper-V hosts — Microsoft and ZDI flagged this for rapid deployment because it was actively exploited and attractive for ransomware.
- **Defense-in-depth:** restrict who can run local code on Hyper-V hosts (the bug requires local authenticated access); keep hosts off general-purpose/interactive workloads; apply least privilege so a low-priv foothold cannot easily reach the device.
- **Monitoring:** alert on the IOCTL/device-access telemetry above and on host bugchecks following the disclosure.

## References

- [MSRC — CVE-2024-38080 (Windows Hyper-V Elevation of Privilege)](https://msrc.microsoft.com/update-guide/en-US/vulnerability/CVE-2024-38080)
- [ZDI — The July 2024 Security Update Review](https://www.thezdi.com/blog/2024/7/9/the-july-2024-security-update-review)
- [hackyboiz / pwndorei — Hyper-V 1-day Class: CVE-2024-38080 (technical analysis + PoC)](https://hackyboiz.github.io/2024/09/01/pwndorei/hyperv-1dayclass_CVE-2024-38080/)
- [Wiz vulnerability database — CVE-2024-38080](https://www.wiz.io/vulnerability-database/cve/cve-2024-38080)
- [Rapid7 — CVE-2024-38080](https://www.rapid7.com/db/vulnerabilities/msft-cve-2024-38080/)
