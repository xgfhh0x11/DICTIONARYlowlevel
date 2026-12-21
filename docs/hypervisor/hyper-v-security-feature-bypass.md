# Hyper-V security feature bypass (CVE-2022-21900)
> A Windows Hyper-V security-feature-bypass flaw lets an authenticated attacker on the adjacent/virtualization boundary circumvent a hypervisor-enforced protection, weakening an isolation guarantee without itself granting code execution (CVE-2022-21900, unique from CVE-2022-21905, January 2022).

## Mechanism

!!! note "Bug class / invariant"
    A **security feature bypass (SFB)** is not memory corruption; it is a logic
    or enforcement gap where a protection boundary the hypervisor is *supposed*
    to guarantee can be sidestepped. The broken invariant is the **enforcement
    of an isolation/integrity policy** that Hyper-V advertises (for example, the
    virtualization-based-security guarantees that keep guest, host, and secure
    kernel state separated, or that constrain what memory/permissions a context
    may obtain).

    When that enforcement is incomplete, an attacker who already has a foothold
    (CVE-2022-21900 carries an adjacent/authenticated vector per its CVSS) can
    reach a state the policy should forbid — e.g. influencing memory-permission
    or isolation decisions that virtualization-based security is meant to lock
    down. Microsoft published it alongside the related Hyper-V SFB
    **CVE-2022-21905** in the same January 2022 set; the two are distinct CVEs
    covering the same general class.

    Crucially, an SFB **lowers a defense** rather than directly executing code.
    On its own it does not give SYSTEM or host RCE; its danger is as an enabling
    primitive — it removes a mitigation so that a *second* bug (a memory-safety
    flaw, an EoP, or an escape) becomes exploitable or more reliable. That is why
    SFBs are catalogued as boundary-integrity weaknesses, not standalone
    escalations.

!!! warning
    Treat an SFB as a force-multiplier. Defenders sometimes deprioritize "bypass
    only, no RCE" issues; in practice these are the rungs that make other
    Hyper-V bugs reachable, so they belong on the same patch cadence as EoP/RCE.

## Walkthrough

High-level only — Microsoft's advisory states the bypass class and impact without
publishing a trigger. The shape below is generic to hypervisor SFBs.

??? example "Conceptual flow (security feature bypass)"
    ```text
    1. Identify a protection Hyper-V/VBS is meant to enforce on a boundary
       (e.g. an isolation or memory-permission/integrity guarantee).

    2. From the authenticated/adjacent position the CVSS vector implies, drive
       an operation sequence the enforcement logic does not fully cover.

    3. The hypervisor accepts a state/transition the policy should have denied
       -> the protection is bypassed (the guarantee no longer holds).

    4. Standalone result: a weakened boundary (no code exec). In a real chain,
       this bypass is paired with a separate memory-corruption or EoP bug to
       achieve impact that the now-bypassed feature would otherwise have blocked.
    ```

Affected per the advisory: a broad range of Windows 10/11 and Windows Server
(2012/2012 R2/2016/2019/2022) builds carrying the Hyper-V role / VBS surface.

## Detection

- Integrity/attestation telemetry: VBS, HVCI, or measured-boot/attestation state
  that reports a protection as bypassed, disabled, or inconsistent with policy.
- Host EDR: unexpected changes to memory protections or isolation state on a
  Hyper-V host that should be immutable under the enforced feature.
- Correlate SFB-attempt indicators with subsequent exploitation of a second bug;
  an isolated "bypass only" event preceding an EoP/RCE attempt is the chain to
  hunt for.

## Mitigation

- **Apply the January 2022 cumulative updates** addressing CVE-2022-21900 (and
  CVE-2022-21905) — per-build KBs such as KB5009543/KB5009555/KB5009557 and the
  Server equivalents. Patching restores the enforcement the bypass defeated.
- Keep virtualization-based security (VBS) and Hypervisor-protected Code
  Integrity (HVCI) enabled; an SFB undermines these, so the fix plus enabled VBS
  is what re-establishes the boundary.
- Defense-in-depth: assume an unpatched SFB enables other bugs — prioritize it on
  the same cadence as EoP/RCE rather than deferring "bypass only" findings.

## References

- [MSRC — CVE-2022-21900: Windows Hyper-V Security Feature Bypass Vulnerability](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2022-21900)
- [Rapid7 — CVE-2022-21900: Windows Hyper-V Security Feature Bypass](https://www.rapid7.com/db/vulnerabilities/msft-cve-2022-21900/)
- [CVE Details — CVE-2022-21900 (unique from CVE-2022-21905)](https://www.cvedetails.com/cve/CVE-2022-21900/)
