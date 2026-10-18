# SPTM (Secure Page Table Monitor)
> A monitor more privileged than XNU that exclusively owns page-table updates, so even a kernel-write attacker cannot map arbitrary executable or writable memory.

## Mechanism

!!! note "Invariant: only SPTM may mutate page tables, and it never grants W^X violations"
    On Apple silicon (A15-or-later and M2-or-later SoCs), the **Secure Page Table Monitor (SPTM)** runs at a privilege level *above* the XNU kernel. Per Apple, SPTM and the **Trusted Execution Monitor (TXM)** are "designed to work together to help protect page tables for both user and kernel processes against modification … including when attackers have kernel write capabilities."

    The enforced invariant is that the *only* code path that can write a page-table entry (PTE) is inside SPTM. The kernel may *request* a mapping change, but SPTM validates every request against its own policy before committing it. This means a compromised kernel — even one with an arbitrary kernel-virtual write and control-flow hijack — cannot directly flip a page to executable, remove write protection from kernel text, or create a writable-and-executable mapping. The security property survives kernel compromise because the kernel is *outside* the trust boundary.

    SPTM "relies on new silicon primitives that are an evolution of the Fast Permission Restrictions that PPL utilizes." On A15/M2-class SoCs, "SPTM (in combination with TXM) replaces the PPL, providing a smaller attack surface that doesn't rely on trust of the kernel, even during early boot."

## Walkthrough

At a high level, the design splits responsibilities across privilege domains so that no single compromise grants full memory-mapping control:

- **SPTM** owns the page tables. It maintains per-frame type/ownership accounting so a physical page used for, say, kernel page tables cannot simultaneously be remapped as attacker-writable data. It mediates *all* PTE writes.
- **TXM** is the lower-privileged policy engine: it decides *what is allowed to become executable* (code-signing / trust policy). SPTM consults that decision but holds the actual write capability.
- **XNU (kernel)** is treated as untrusted with respect to memory permissions. To change a mapping it must call up into SPTM, which checks the request.

Apple notes the split is deliberate so that "a TXM compromise doesn't automatically translate to an SPTM bypass due to this privilege separation and the governing of trust between them."

??? example "How an attacker would have to defeat it (conceptual)"
    A classic kernel exploit chain ends by making attacker-controlled data executable (to run a shellcode/JIT payload) or by un-protecting kernel text to patch it. Under SPTM:

    1. A kernel R/W primitive no longer suffices — writing to the in-memory PTE bytes does nothing, because the MMU walks tables that only SPTM can author, and SPTM re-validates.
    2. The attacker would instead need a logic flaw *inside SPTM itself* (a tiny, audited codebase), or a confused-deputy bug where SPTM can be coaxed into authorizing an illegitimate mapping.
    3. Defeating TXM alone (the code-trust policy) still does not yield arbitrary PTE control, by design.

    This raises exploitation cost from "kernel write" to "monitor compromise," which is the intended effect.

## Detection

!!! warning "This is a platform invariant, not a tunable — verify presence, not configuration"
    - **Inventory the SoC.** SPTM only exists on A15-or-later / M2-or-later silicon. For fleet/MDM blue teams, confirm device models map to these generations; older devices fall back to **PPL** (`ppl`). Apple's "Apple SoC security" support page publishes the per-chip feature table.
    - **OS-version gating.** SPTM/TXM landed with the iOS 17 / macOS Sonoma generation. Devices stuck on older OSes do not benefit even on capable silicon — track OS version via MDM.
    - **Crash/panic telemetry.** Attempts to violate the page-table invariant surface as kernel panics with monitor-related signatures (SPTM/TXM aborts) rather than silent success. A spike in such panics on a managed device is a strong tampering/exploitation signal worth escalating.
    - **Jailbreak posture.** Successful persistent code injection on SPTM-class devices implies a monitor-level break; device-attestation / managed-device-attestation failures are a meaningful host signal.

## Mitigation

!!! note "Enablement and hardening"
    - SPTM is **always on** for supported hardware running a supported OS; there is no opt-in/opt-out switch for users. The hardening action is **keep devices on current OS versions and on SPTM-capable hardware**, enforced via MDM minimum-OS and supervised-device policies.
    - Combine with the rest of the platform integrity stack — `ktrr`/`ctrr` (immutable kernel text at the memory-controller level), `kheap-segregation`, and pointer authentication (`arm-pointer-authentication`) — so that the steps *before* the final "make memory executable" stage are also expensive.
    - **Known caveats / residual risk:** SPTM moves the bar but is not unbreakable. It is itself software in a privileged domain; a logic flaw in SPTM or in the SPTM↔TXM trust handshake could undermine the guarantee. Side-channel and fault-injection research against Apple silicon is ongoing. SPTM also does not stop data-only / corruption-of-non-code attacks that never need new executable mappings.

## References

- [Apple Platform Security — Operating system integrity](https://support.apple.com/guide/security/operating-system-integrity-sec8b776536b/web)
- [Apple Platform Security — Apple SoC security](https://support.apple.com/guide/security/apple-soc-security-sec87716a080/web)
