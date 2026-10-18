# Virtualization-Based Security (VBS)

> Windows uses the hypervisor to carve the OS into trust levels so a compromised kernel cannot reach the most sensitive code and data.

## Mechanism

!!! note "The invariant"
    VBS rests on a single architectural shift: **the NT kernel is no longer the
    highest privilege on the machine.** The Windows hypervisor (Hyper-V) runs
    beneath the OS and partitions execution into **Virtual Trust Levels**.
    `VTL0` (Normal World) hosts the conventional NT kernel and drivers; `VTL1`
    (Secure World) hosts the **Secure Kernel** and isolated trustlets. The
    hypervisor uses Second-Level Address Translation (SLAT / EPT / RVI) to give
    VTL1 a memory view VTL0 cannot tamper with — VTL0 page tables simply cannot
    express access to VTL1-owned physical pages.

The security boundary that VBS crosses *for the attacker* is the assumption that
"ring-0 owns everything." Even with arbitrary kernel read/write in VTL0, an
attacker cannot:

- Make a page executable without VTL1 (the Secure Kernel) signing off — this is
  the basis of HVCI / Memory Integrity, where W^X is enforced from a higher
  privilege level so kernel pages are never simultaneously writable and
  executable.
- Read VTL1-protected secrets (e.g., Credential Guard's NTLM hashes / Kerberos
  tickets live in an isolated LSA trustlet).
- Modify VTL1-protected read-only kernel data (the substrate for Kernel Data
  Protection).

DMA-capable devices must sit behind an IOMMU/SMMU so a malicious device cannot
bypass SLAT and write VTL1 memory directly.

## Walkthrough

Conceptually, the trust model layers as follows:

```
   VTL1 (Secure World)        VTL0 (Normal World)
   ┌──────────────────┐       ┌──────────────────┐
   │ Secure Kernel     │      │ NT kernel + drivers│
   │ + trustlets       │      │ (assumed breakable)│
   │ (HVCI, CredGuard, │      │                    │
   │  KDP, HyperGuard) │      │                    │
   └─────────┬─────────┘      └─────────┬──────────┘
             │   Windows Hypervisor (Ring -1)        │
             └────────── SLAT / IOMMU ───────────────┘
```

High-level boot/enforcement flow (from public Microsoft documentation):

1. UEFI Secure Boot launches a measured, signed boot chain; the hypervisor and
   Secure Kernel are loaded as part of trusted boot.
2. The hypervisor enables SLAT and marks VTL1 physical pages inaccessible to
   VTL0.
3. With Memory Integrity (HVCI) on, any VTL0 request to mark a kernel page
   executable is brokered to the Secure Kernel, which validates the page against
   code-integrity policy *before* permitting an executable mapping. Executable
   pages are never left writable.

!!! warning
    VBS is a *containment* boundary, not a vulnerability eliminator. A bug in the
    Secure Kernel, a signed-but-vulnerable VTL0 driver loaded before HVCI policy,
    or weak firmware/SMM (see WSMT/SMM hardening below) can erode the guarantee.

## Detection

- **Configuration / posture telemetry:** query `Win32_DeviceGuard`
  (`msinfo32` → "Virtualization-based security" → *Running*, and
  `SecurityServicesRunning` listing HVCI/Credential Guard). EDRs and MDM
  baselines should alert when VBS/HVCI flips from *Running* to *Off*.
- **Registry monitoring:** watch the Device Guard keys under
  `HKLM\SYSTEM\CurrentControlSet\Control\DeviceGuard` and
  `...\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity` for `Enabled`
  being cleared — a common precursor to loading an unsigned driver.
- **Event logs:** Hyper-V / Kernel-Integrity (`Microsoft-Windows-CodeIntegrity`)
  events for blocked/unsigned image loads; boot-configuration changes
  (`bcdedit` edits to `hypervisorlaunchtype`).
- **Anomaly:** sudden disablement of VBS followed by a reboot and a new
  third-party kernel driver is a classic "bring-your-own-vulnerable-driver"
  staging pattern.

## Mitigation

- **Enable and lock VBS + Memory Integrity (HVCI).** Enforce via Group Policy
  (*Turn on Virtualization Based Security*) or MDM; prefer **UEFI lock** so the
  setting cannot be silently toggled from the OS.
- **Meet the hardware baseline:** 64-bit CPU with VT-x/AMD-V, SLAT (EPT/RVI),
  IOMMU (VT-d/AMD-Vi/SMMU), TPM 2.0, Secure Boot, and WSMT-compliant SMM
  hardening.
- **Add complementary VTL1 services:** Credential Guard, Kernel Data Protection,
  HyperGuard (Secure Kernel PatchGuard), and a vulnerable-driver blocklist.
- **Validate drivers** against Memory Integrity using Driver Verifier's Code
  Integrity checks and the HLK Hypervisor Code Integrity Readiness test before
  deployment.

## References

- [Virtualization-based Security (VBS) — Microsoft Learn](https://learn.microsoft.com/en-us/windows-hardware/design/device-experiences/oem-vbs)
- [Enable virtualization-based protection of code integrity (Memory Integrity / HVCI) — Microsoft Learn](https://learn.microsoft.com/en-us/windows/security/threat-protection/device-guard/enable-virtualization-based-protection-of-code-integrity)
