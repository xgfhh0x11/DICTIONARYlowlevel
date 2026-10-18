# Smart App Control (SAC)

> A Windows 11 app-execution-control feature that fuses cloud/AI app-trust prediction with code-integrity enforcement, blocking untrusted, unsigned, or unknown code by default.

## Mechanism

!!! note "Invariant"
    Smart App Control inverts the default trust model: a binary runs only if it *earns* trust. Per Microsoft, it "selectively allows apps and binaries to run only if they're likely to be safe." Trust is granted by one of two signals — (1) Microsoft's app intelligence services predict the app is safe, or (2) if no prediction can be made, the app "is signed with a certificate issued by a certificate authority (CA) within the Trusted Root Program." Everything else is denied: "Malware, Potentially Unwanted Apps (PUA), and unknown, unsigned code are blocked by default." Because SAC "is itself a special type of WDAC policy" / builds on [App Control for Business](app-control-for-business-wdac.md), the enforcement boundary is the kernel code-integrity engine, not a userland heuristic.

This is a **defensive mitigation, not a vulnerability**. It "goes beyond previous built-in browser protections by adding another layer of security that's woven directly into the core of the OS at the process level," and "builds on top of the same cloud-based AI used in *App Control for Business* to predict the safety of an application." It also "blocks unknown script files and macros from the web."

## Walkthrough

!!! warning "Conceptual / operational"
    High-level behavior from Microsoft's public docs.

1. **Lifetime / clean-install constraint.** SAC "is designed to protect a device for its entire lifetime. As such, it can only be enabled on a clean install" of a Windows version containing the feature (resetting the PC counts as a clean install). Requires Windows 11 version 22572 or higher and is region-gated.
2. **Evaluation mode.** SAC "runs in the background, observing activity on the device … evaluating whether the device is a good fit for the protection it offers based on the variety of apps installed and used." If it would get in the user's way (e.g. developers/corporate users), "we automatically turn Smart App Control off."
3. **Enforcement mode.** SAC is "actively protecting your device. Apps cannot be run unless they are recognized by Microsoft's app intelligence services, or they are signed with a trusted certificate." The user gets a toast notification on transition to enforcement.
4. **Decision per binary.** At launch, SAC consults the daily-updated cloud intelligence; on a no-prediction result it falls back to the trusted-CA signing check; otherwise the binary (exe, dll, installer temp files, scripts, uninstallers) is blocked.

??? example "How to inspect state"
    Microsoft directs users to **Settings &gt; Windows Security &gt; App and Browser Control**: an **On** selection means enforcement mode, **Evaluation** means evaluation mode, **Off** means SAC is not running. Some older Microsoft binaries are treated as unsafe (they appear on the App Control "enforced blocks" list) and are blocked unless trust-signed.

## Detection

- **Verify it is enabled / which mode.** Read **Settings &gt; Windows Security &gt; App and Browser Control** (On / Evaluation / Off), or query the policy state programmatically since SAC is implemented as a WDAC/App Control policy — App Control policy status and the code-integrity event channels reflect it.
- **Block telemetry.** SAC enforcement and audit decisions surface through the **Code Integrity / AppLocker-style** event channels (e.g. CodeIntegrity Operational and the App Control event logs) — blocked-binary events identify the file, hash, and signer. Defender for Endpoint can hunt these centrally.
- **Bypass attempts look like:** repeated code-integrity block events for unsigned/unknown binaries; attempts to run trusted-but-abusable Microsoft binaries on the enforced-block list (LOLBins); social-engineering a user toward turning SAC **Off** (which, by design, is hard to reverse — see Mitigation); or staging payloads as signed-by-trusted-CA code to satisfy the fallback signing check.

## Mitigation

- SAC is the mitigation. Recommended hardening: keep devices on monthly Windows Update so cloud intelligence and the experience stay current; and, for developers/ISVs, "sign all their application code with a code signing certificate from any certificate authority in the Microsoft Trusted Root Program … include all binaries, such as exe, dll, temp installer files, scripts, and uninstallers" (Microsoft Trusted Signing simplifies this).
- **Caveats / scope:**
    - **One-way off switch.** SAC is built to last a device's lifetime; once turned off it can only be re-enabled by a clean install/reset. Treat an Off transition as a high-value security event.
    - **Not for managed enterprises.** "Smart App Control is disabled on devices enrolled in enterprise management." Microsoft recommends enterprises running line-of-business apps "continue to use *App Control for Business*" for explicit policy control.
    - **Trust-fallback exposure.** Any binary signed by a Trusted Root Program CA passes the no-prediction fallback, so abuse of trusted/abusable signed binaries (LOLBins, vulnerable signed drivers) remains a residual surface — pair with the [Microsoft vulnerable driver blocklist](app-control-for-business-wdac.md) and explicit WDAC rules.
    - Region- and clean-install-gated; not universally available.

## References

- [Smart App Control overview — Microsoft Learn](https://learn.microsoft.com/en-us/windows/apps/develop/smart-app-control/overview)
- [Windows 11 Security Book — Application and driver control (Smart App Control) — Microsoft Learn](https://learn.microsoft.com/en-us/windows/security/book/application-security-application-and-driver-control)
- [Application Control for Windows (App Control for Business / WDAC) — Microsoft Learn](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/windows-defender-application-control/wdac)
