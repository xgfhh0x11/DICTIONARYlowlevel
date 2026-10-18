# Hypervisor-Protected Code Integrity (HVCI)

> HVCI (Memory Integrity) uses VBS to enforce signed-only, W^X kernel code by moving the code-integrity decision into a hypervisor-isolated VTL1 that assumes the VTL0 kernel can be compromised.

## Mechanism

!!! note "Security invariant"
    Kernel memory must never be **simultaneously writable and executable**, and any page that becomes executable in kernel mode must contain code that passed Code Integrity (signature) verification. HVCI enforces this W^X-plus-signing invariant from VTL1, so a compromised VTL0 kernel cannot mark attacker-controlled memory executable.

Without HVCI, a kernel-mode attacker can allocate memory, write a payload, flip it to executable, and run it — the classic route for unsigned drivers, code injection, and many post-exploitation primitives. HVCI removes that capability. VBS uses the Windows hypervisor to create VTL1 (a more privileged "secure world"). The authority to make a physical page executable for the kernel is governed by **Second-Level Address Translation (SLAT / EPT)** controlled by VTL1, not VTL0. The VTL0 kernel can request a page be made executable, but only VTL1's code-integrity logic — running in isolation it cannot tamper with — grants it, and only after the page's contents satisfy the Code Integrity policy. The result: the normal kernel can never hold a writable+executable page, and only properly signed code ever executes in kernel mode.

This is the modern incarnation of Device Guard's kernel-mode code integrity (KMCI). It complements user-mode Code Integrity Guard (`code-integrity-guard.md`) and pairs naturally with `windows-kernel-cfg.md`, whose CFG bitmap for kernel drivers HVCI also protects from modification.

## Walkthrough

!!! note "How it operates"
    - At boot, the hypervisor launches and establishes VTL1; the Secure Kernel and the code-integrity service initialize inside it.
    - When a driver loads or kernel code pages are mapped executable, VTL0 must ask VTL1 to update SLAT/EPT permissions.
    - VTL1 verifies the code against the CI policy (valid signature / allowed catalog) before granting execute, and never grants write+execute together.
    - Attempts to execute unsigned or modified kernel code fail; data-only pages stay non-executable.

Known bypass *classes* (conceptual, defense context): **data-only attacks** that never need new executable code (corrupting function pointers, page tables, or security-relevant data — which is why `kernel-data-protection.md` and SKPG exist); abuse of an **already-signed but vulnerable driver** (the "bring your own vulnerable driver" pattern, mitigated by `vulnerable-signed-firmware-access-drivers.md` and the Microsoft vulnerable-driver blocklist); flaws in the **Secure Kernel / hypervisor** itself; and simply running on hosts where HVCI is not enabled. HVCI does not stop ROP/JOP that reuses existing signed code — it stops *new* unsigned code, so it is paired with CFG and shadow stacks.

## Detection

- Verify HVCI is actually running, not just configured: `Get-CimInstance -ClassName Win32_DeviceGuard -Namespace root\Microsoft\Windows\DeviceGuard`. `SecurityServicesRunning` containing `2` means Memory Integrity is running; `VirtualizationBasedSecurityStatus = 2` confirms VBS is enabled and running.
- `msinfo32.exe` System Summary lists VBS and "Hypervisor enforced Code Integrity" under the security properties at the bottom.
- Windows Security > Device security > Core isolation shows Memory Integrity on/off; Windows 11 22H2+ raises a warning when it is off.
- EDR/telemetry: alert on registry edits under `HKLM\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity`, on `bcdedit` changes disabling the hypervisor, and on attempts to load unsigned or blocklisted drivers (which HVCI blocks and which generate Code Integrity event-log entries).

## Mitigation

- Turn on Memory Integrity via Windows Security, Intune (Virtualization Based Technology > Hypervisor Enforced Code Integrity), Group Policy (System > Device Guard > Turn on VBS), or the DeviceGuard registry keys; it is on by default on clean Windows 11 installs and Secured-core PCs.
- Prefer **Enabled with UEFI lock** where you must prevent remote/policy disablement; understand that disabling then requires UEFI access.
- Pre-validate driver and hardware compatibility on a test ring first — incompatible drivers can fail to load or, rarely, cause boot failure. MBEC (Intel) / GMET (AMD) capable CPUs avoid the slower "Restricted User Mode" emulation path.
- Pair with the full kernel-defense stack: `hyperguard.md` (SKPG), `windows-kernel-cfg.md`, `kernel-data-protection.md`, `credential-guard.md`, and the vulnerable-driver blocklist; keep firmware and the Secure Kernel patched.

## References

- [Microsoft Learn: Enable memory integrity (HVCI / VBS)](https://learn.microsoft.com/en-us/windows/security/hardware-security/enable-virtualization-based-protection-of-code-integrity)
- [Microsoft Learn: Memory integrity enablement (OEM)](https://learn.microsoft.com/en-us/windows-hardware/design/device-experiences/oem-hvci-enablement)
- [Microsoft Learn: Driver compatibility with HVCI](https://learn.microsoft.com/en-us/windows-hardware/test/hlk/testref/driver-compatibility-with-device-guard)
