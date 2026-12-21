# Windows Secure Kernel Mode VBS downgrade EoP (CVE-2024-21302)

> An admin-level actor rolls back Virtualization-Based Security (VBS) binaries to older, vulnerable versions, "unpatching" the secure kernel while the OS still reports itself fully updated.

## Mechanism

!!! note "Invariant: a patched security boundary must stay patched"
    VBS isolates a Secure Kernel (`securekernel.exe`) and Isolated User Mode (IUM, e.g. Credential Guard's LSAISO) behind the hypervisor so that even a compromised normal-world kernel cannot read their secrets. The implicit invariant is that the *code* enforcing that boundary is current and trustworthy.

    CVE-2024-21302 breaks the invariant by attacking **version**, not memory. SafeBreach's "Windows Downdate" research (Alon Leviev) showed that the Windows servicing path could be coerced into installing *older* VBS components. The deeper root cause is a bug class Leviev named **False File Immutability (FFI)**: code assumed that denying write-sharing made a file immutable, when in fact the file could still be swapped/redirected. By replacing current secure-mode files (the secure kernel, IUM processes, `ci.dll`) with previously patched-but-vulnerable versions, an attacker reintroduces already-fixed bugs and can bypass VBS — all while update/scan tooling sees a "fully updated" system. The flaw requires existing administrator privileges and is therefore an elevation/defense-downgrade, not initial access.

## Walkthrough

!!! warning "Conceptual only — defenders' view of the public disclosure"
    1. Attacker already holds local admin. The goal is to defeat VBS-protected secrets (e.g. Credential Guard) rather than gain admin.
    2. Using the downgrade technique, the attacker stages *old* signed copies of VBS-relevant binaries (secure kernel, IUM image, code-integrity DLL). Because the files are Microsoft-signed legitimate older builds, signature checks pass.
    3. The servicing/boot path is steered to load the downgraded components on next boot, so the secure world runs code with known, already-disclosed weaknesses.
    4. The reintroduced vulnerability is then exploited to cross the VBS boundary (read isolated secrets / weaken Hypervisor-protected Code Integrity).
    5. Update and recovery tools continue to report the system as patched, providing stealth.

## Detection

- **File integrity monitoring (FIM)** on VBS/secure-mode binaries (`securekernel*.exe`, IUM images, `ci.dll`, hypervisor) — flag any version *regression* or modification, not just absence of the latest update.
- Alert on **version downgrades** of OS components: compare installed file versions against the expected baseline; a fully "updated" system whose core security binaries are older than the build's baseline is anomalous.
- Watch for tampering with the boot/servicing path and for unexpected writes to component stores while running with admin tokens.
- SafeBreach's guidance: EDR/endpoint solutions should monitor and detect **downgrade procedures themselves**, even ones that do not visibly cross a defined security boundary.

## Mitigation

- Apply Microsoft's update. The VBS hardening mitigation ships a Microsoft-signed **revocation policy (`SkuSiPolicy.p7b`)** that **blocks outdated VBS system files from loading during startup and locks the policy to the device via UEFI firmware**, preventing the rollback.
- Enable VBS with strong configuration: turn on the **UEFI lock** and the **"Mandatory"** enforcement flag so the VBS configuration cannot be silently weakened (once the UEFI lock is set, VBS config cannot be modified). Apply the revocation policy carefully — misapplication can cause boot failures.
- Defense in depth: enforce least privilege so fewer actors hold the admin token the attack presupposes; protect the servicing path; keep Secure Boot enabled.

## References

- [SafeBreach — Update on Windows Downdate (downgrade attacks)](https://www.safebreach.com/blog/update-on-windows-downdate-downgrade-attacks/)
- [Qualys — Understanding CVE-2024-21302 Secure Kernel Mode EoP](https://blog.qualys.com/vulnerabilities-threat-research/2024/08/12/understanding-the-new-windows-secure-kernel-mode-elevation-of-privilege-vulnerability-cve-2024-21302)
- [BleepingComputer — Windows Update downgrade attack unpatches fully-updated systems](https://www.bleepingcomputer.com/news/microsoft/windows-update-downgrade-attack-unpatches-fully-updated-systems/)

## See also

- [cve-2016-7255-one-bit-pte-flip-privesc.md](cve-2016-7255-one-bit-pte-flip-privesc.md)
