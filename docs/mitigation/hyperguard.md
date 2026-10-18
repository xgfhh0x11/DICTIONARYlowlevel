# HyperGuard (Secure Kernel Patch Guard)

> HyperGuard / SKPG enforces NT kernel and Secure Kernel integrity from VTL1, where attacker-controlled VTL0 kernel code cannot reach or disable it.

## Mechanism

!!! note "Security invariant"
    Critical kernel structures and security policy must not be silently modified at runtime. HyperGuard (Secure Kernel Patch Guard, SKPG) enforces this invariant from a **higher trust boundary** than the thing it protects, so a fully compromised NT kernel still cannot tamper with the guard or its checks undetected.

Classic PatchGuard (KPP, see `kpp.md`) runs entirely inside the NT kernel in VTL0. Because it shares the same privilege domain as the code it polices, a sufficiently capable kernel-mode attacker can locate, neuter, or race its checks. HyperGuard closes that gap by relocating integrity verification into **VTL1**, the Secure Kernel environment created by Virtualization-Based Security (VBS). The hypervisor partitions memory into Virtual Trust Levels; VTL1 is strictly more privileged than VTL0 and its memory is not mappable or writable from VTL0. Code running in the normal kernel therefore cannot read SKPG's state, patch its verification routines, or forge its results.

SKPG monitors a set of "extents" — described regions of memory and configuration it considers security-critical: hypervisor and Secure Kernel structures, EPT/SLAT and VMCS state, selected NT kernel code and read-only data, MSRs and control registers, and security policy that VBS depends on. On a detected mismatch it raises a bug check (commonly a CRITICAL_STRUCTURE_CORRUPTION / `0x109` class stop), the same fail-closed response PatchGuard uses.

## Walkthrough

!!! warning "Conceptual only"
    The following is a high-level description from public reverse-engineering writeups. No offsets, structure layouts, or bypass code are reproduced.

- During Secure Kernel initialization, SKPG registers the regions ("extents") it will watch and snapshots their expected state.
- Verification is driven from VTL1 on a **randomized schedule** (a patch-guard timer object fired at irregular intervals), so checks are hard to predict and skip across.
- Because the verifier, its scheduling, and the reference state all live in VTL1, a VTL0 kernel rootkit cannot observe when a check will run nor patch the comparison.
- A divergence between observed and expected state triggers a fail-closed bug check rather than a recoverable error.

Known bypass *classes* (conceptual): attacks that do not require modifying a guarded extent (e.g., abusing data-only structures SKPG does not cover), logic flaws inside the Secure Kernel itself that let VTL0 influence VTL1 (the subject of dedicated Secure Kernel bug research), or environments where VBS/HVCI is simply not enabled so SKPG never initializes. HyperGuard raises cost; it is not a guarantee against a Secure Kernel vulnerability.

## Detection

- Confirm VBS and the Secure Kernel are actually running before relying on SKPG: `Get-CimInstance -ClassName Win32_DeviceGuard -Namespace root\Microsoft\Windows\DeviceGuard` and check `VirtualizationBasedSecurityStatus = 2` (enabled and running). `msinfo32.exe` System Summary also reports VBS status.
- SKPG enforcement surfaces as kernel bug checks (CRITICAL_STRUCTURE_CORRUPTION / `0x109` family). Collect and triage crash dumps centrally; a cluster of such stops can indicate tampering attempts or driver incompatibility.
- EDR/host telemetry: alert on attempts to disable VBS/HVCI (registry writes under `HKLM\SYSTEM\CurrentControlSet\Control\DeviceGuard`), unsigned/unexpected drivers loading, and boot configuration changes that turn off the hypervisor (`bcdedit` hypervisorlaunchtype edits).
- Treat a host that reports VBS "enabled but not running" as unprotected and investigate why the Secure Kernel did not launch.

## Mitigation

- Enable VBS with the hypervisor and Secure Kernel; SKPG is a property of that environment rather than a separately toggled feature. Pair it with `hypervisor-protected-code-integrity.md` (HVCI) so kernel code is also signed-only and W^X.
- Use **UEFI lock** for VBS where remote/policy-based disablement is a concern, so an attacker cannot quietly turn the protection off.
- Combine with complementary kernel hardening that lives in VTL1's threat model: `credential-guard.md`, `kernel-data-protection.md`, and `windows-kernel-cfg.md`.
- Keep firmware, the hypervisor, and the Secure Kernel patched — Secure Kernel vulnerabilities are the primary realistic path around SKPG, so timely OS/firmware updates matter more than configuration tweaks.
- Validate driver compatibility before broad rollout; a fail-closed bug check on incompatible drivers is the intended behavior.

## References

- [HyperGuard – Secure Kernel Patch Guard: Part 1 – SKPG Initialization (Winsider / windows-internals.com)](https://windows-internals.com/hyperguard-secure-kernel-patch-guard-part-1-skpg-initialization/)
- [HyperGuard – Secure Kernel Patch Guard: Part 2 – SKPG Extents (Winsider / windows-internals.com)](https://windows-internals.com/hyperguard-secure-kernel-patch-guard-part-2-skpg-extents/)
- [Analysis of Windows Secure Kernel security bugs (Radboud University MSc thesis, 2025)](https://www.cs.ru.nl/masters-theses/2025/J_Jagt___Analysis_of_Windows_Secure_Kernel_security_bugs.pdf)
- [Microsoft Learn: Enable memory integrity (VBS / Secure Kernel)](https://learn.microsoft.com/en-us/windows/security/hardware-security/enable-virtualization-based-protection-of-code-integrity)
