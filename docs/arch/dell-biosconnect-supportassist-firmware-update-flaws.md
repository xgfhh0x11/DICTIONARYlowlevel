# Dell BIOSConnect / SupportAssist firmware update flaws (CVE-2021-21571)

> A chain of four flaws in Dell's BIOSConnect pre-boot feature — an insecure TLS check that accepts any valid wildcard certificate plus three BIOS overflows — let a privileged-network attacker impersonate Dell.com and run code in the UEFI/BIOS, bypassing Secure Boot on ~129 models.

## Mechanism

!!! note "Why it works — the BIOS trusts the network before the OS exists"
    BIOSConnect is a UEFI feature (part of Dell SupportAssist) that performs **remote OS recovery and firmware update** from pre-boot: it brings up networking, HTTPS-downloads an image from a Dell backend into a RAMDisk, and boots/flashes it. The platform invariant it must uphold is that the downloaded payload genuinely comes from Dell and is authentic — because whatever it runs executes at the firmware trust level, *above* the OS and outside Secure Boot's reach.

    **CVE-2021-21571** breaks the authenticity check. When BIOSConnect opens its TLS connection to the Dell HTTP backend, it accepts **any valid wildcard certificate signed by any of the built-in CAs**, instead of pinning to `*.dell.com`/`downloads.dell.com`. Combined with hardcoded DNS resolution, an attacker in a privileged network position (ARP spoofing, DNS poisoning, rogue device) can present a legitimately-issued certificate for an unrelated domain, satisfy validation, and **impersonate Dell** — delivering attacker-controlled content into the pre-boot environment.

    That MITM foothold then feeds three **overflow bugs** — **CVE-2021-21572 / 21573 / 21574** (two in the OS-recovery path, one in the firmware-update path) — each of which independently yields arbitrary code execution in the BIOS. The net effect: a network attacker runs code at firmware privilege, defeating OS-level controls and Secure Boot, and can persist undetectably. The whole chain is reachable only when BIOSConnect is invoked, but it works even on Secured-core PCs.

## Walkthrough

This summarizes Eclypsium's disclosed analysis (DSA-2021-106); it is a conceptual trust-boundary walkthrough, not a weaponized chain.

1. **Position.** Attacker gains a privileged-network position on the victim's segment (e.g. ARP/DNS spoofing) so it can intercept the pre-boot HTTPS request.
2. **Trigger.** Victim invokes BIOSConnect — manually via the BIOS menu ("Update Firmware" / "SupportAssist OS Recovery") or after a boot failure.
3. **Impersonate (CVE-2021-21571).** BIOSConnect connects to what it believes is Dell. The attacker terminates TLS using *any* valid wildcard certificate from a built-in CA; BIOSConnect accepts it:

```text
BIOSConnect ──HTTPS──> [ attacker MITM ]
    presents cert for "*.attacker-controlled.example"  (valid, CA-signed)
    BIOSConnect: certificate accepted  ✗ (should require *.dell.com)
```

4. **Deliver payload (CVE-2021-21572/21573/21574).** The attacker returns a crafted recovery/update image that overflows a BIOSConnect buffer, redirecting execution in the BIOS.
5. **Execute.** Attacker code runs at firmware privilege, controlling subsequent boot — above and outside Secure Boot.

??? example "Eclypsium-reported scope and severity"
    - Affected: **129 Dell laptop, desktop, and tablet models** (~30 million devices).
    - Cumulative CVSS for the chain: **8.3 (High)**.
    - Bypasses Secure Boot and works on Dell Secured-core PCs.

## Detection

- **Inventory & version check.** Identify affected models and confirm BIOS is at or above the DSA-2021-106 fixed version; out-of-date firmware on the listed models is the primary indicator of exposure.
- **Network posture.** Watch for BIOSConnect/pre-boot HTTP(S) traffic that does not terminate at genuine Dell infrastructure, and for L2/L3 spoofing (ARP/DNS anomalies) on segments where firmware updates run.
- **Config audit.** Report systems where BIOSConnect and HTTPS Boot remain enabled, especially on untrusted networks.

## Mitigation

!!! warning "Patch the BIOS, and don't update firmware over BIOSConnect on untrusted networks"
    - Apply Dell's fixes per **DSA-2021-106**: CVE-2021-21573 / 21574 were fixed server-side (May 28, 2021); **CVE-2021-21571 and CVE-2021-21572 require a client BIOS update**.
    - Until patched (and as defense in depth), **disable BIOSConnect and HTTPS Boot** via the BIOS Setup menu (F2) or Dell Command | Configure.
    - Update BIOS through trusted channels instead — Dell's driver portal, Windows-based update utilities, or the F12 one-time boot menu — and **manually verify the update hash** rather than relying on BIOSConnect.
    - Run firmware-sensitive recovery/update operations only on trusted networks to deny the MITM precondition.

## References

- [Eclypsium — Multiple Vulnerabilities in Dell BIOSConnect / Remote OS Recovery & Firmware Update (CVE-2021-21571/21572/21573/21574)](https://eclypsium.com/blog/eclypsium-discovers-multiple-vulnerabilities-affecting-129-dell-models-via-dell-remote-os-recovery-and-firmware-update-capabilities/)
- [Qualys ThreatPROTECT — Dell Client Platform BIOSConnect and HTTPS Boot Multiple Vulnerabilities (DSA-2021-106)](https://threatprotect.qualys.com/2021/06/28/dell-client-platform-biosconnect-and-https-boot-multiple-vulnerabilities-dsa-2021-106-cve-2021-21571-cve-2021-21572-cve-2021-21573-cve-2021-21574/)
