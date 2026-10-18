# TXM (Trusted Execution Monitor)
> A monitor on Apple silicon that enforces code-signing and trust policy — deciding what may become executable — while SPTM holds the page-table write capability.

## Mechanism

!!! note "Invariant: only signed, trusted code may execute, and the kernel cannot overrule that policy"
    The **Trusted Execution Monitor (TXM)** is the policy half of Apple's post-PPL integrity design. Per Apple, SPTM "utiliz[es] the lower privileged TXM to actually enforce the policies that govern code execution." TXM is "responsible for code signing and entitlement verification."

    The enforced invariant: a page may only transition to *executable* if TXM agrees the corresponding code is signed and trusted under platform policy. The kernel, even with full kernel R/W, is not permitted to author that decision — it must ask. Because TXM is a separate, smaller, audited domain (lower-privileged than SPTM but outside the kernel's trust), a kernel compromise does not let an attacker mint a "this is trusted" verdict for arbitrary code.

    Crucially the capability is split: **TXM decides** *what is allowed to be executable*; **SPTM owns the actual PTE write** (see `sptm`). Apple states the architecture is "designed so that a TXM compromise doesn't automatically translate to an SPTM bypass due to this privilege separation and the governing of trust between them."

## Walkthrough

Conceptually, when code wants to run:

1. The kernel (untrusted for this purpose) prepares a mapping and requests that it become executable.
2. **TXM** evaluates the request against code-signing / entitlement / trust-cache policy — is this a signed binary, a permitted JIT region with the right entitlement, etc.
3. If TXM assents, **SPTM** performs the privileged page-table update that actually grants execute permission; SPTM also enforces W^X (a region cannot be writable and executable simultaneously).
4. If TXM refuses, no executable mapping is created regardless of what the kernel "wants."

This replaces the older monolithic **PPL** (`ppl`) on A15-or-later and M2-or-later SoCs with two cooperating monitors, shrinking the attack surface and removing reliance on kernel trust "even during early boot."

??? example "How an attacker would have to defeat it (conceptual)"
    - **Run unsigned code:** the attacker must get TXM to *bless* attacker code as trusted — i.e., subvert the code-signing/entitlement check itself, not just gain kernel control.
    - **Tamper with the trust input:** confuse TXM about what is being authorized (a confused-deputy / TOCTOU around the data TXM inspects).
    - **Escalate past the split:** even a full TXM compromise does not, by design, hand the attacker SPTM's page-table write capability — so a single bug is intended to be insufficient for arbitrary code execution with persistence.

## Detection

!!! warning "Verify the platform invariant; watch for policy-violation panics"
    - **Hardware/OS inventory.** TXM exists alongside SPTM on A15-or-later / M2-or-later silicon on current iOS/macOS generations. Confirm via the per-chip table on Apple's "Apple SoC security" page and via MDM-reported device model + OS version. Older silicon uses PPL (`ppl`).
    - **Code-trust failures.** Attempts to load unsigned or untrusted code that previously might have slipped through manifest as launch failures / `AMFI`-style denials and integrity panics. A pattern of code-signing-violation events on a managed device is an investigation trigger.
    - **Attestation.** Managed-device / app attestation that fails on a supposedly stock device suggests a trust-policy break and should be escalated.
    - **Panic signatures.** Like SPTM, TXM converts policy violations into aborts/panics rather than silent allow; monitor crash telemetry for monitor-related signatures.

## Mitigation

!!! note "Enablement and hardening"
    - TXM is **always on** for supported hardware/OS — there is no user toggle. The operational control is **minimum-OS enforcement and supervised-device policy via MDM**, plus keeping fleets on TXM-capable hardware.
    - Pair with **SPTM** (`sptm`) — TXM's policy verdict is only meaningful because SPTM, not the kernel, performs the privileged mapping — and with the broader integrity stack: `ktrr`/`ctrr`, `hypervisor-protected-code-integrity` on other platforms, pointer authentication (`arm-pointer-authentication`).
    - **Known caveats / residual risk:** TXM is software in a privileged domain and a logic flaw in its signing/entitlement evaluation, or in the SPTM↔TXM handshake, could weaken the guarantee. JIT and other legitimately-writable-then-executable flows are policy-gated but remain a sensitive surface. TXM does not address data-only attacks that never require new executable code.

## References

- [Apple Platform Security — Operating system integrity](https://support.apple.com/guide/security/operating-system-integrity-sec8b776536b/web)
- [Apple Platform Security — Apple SoC security](https://support.apple.com/guide/security/apple-soc-security-sec87716a080/web)
