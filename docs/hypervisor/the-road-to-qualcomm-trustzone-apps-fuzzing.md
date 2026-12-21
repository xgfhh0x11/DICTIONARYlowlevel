# The Road to Qualcomm TrustZone Apps Fuzzing (QSEE trustlet exploitation)

> Check Point Research reverse-engineered Qualcomm's secure-world OS, relocated signed trustlets into the normal world, and feedback-fuzzed them under emulation — finding memory-handling bugs in trustlets across Samsung, LG and Motorola devices.

## Mechanism

!!! note "Why the boundary breaks"
    Qualcomm's **QSEE** (Qualcomm Secure Execution Environment) is one of the most
    widely deployed Android TEEs. Its **trustlets** are signed ELF binaries that
    QSEE's secure-world OS (QSEOS) authenticates and integrity-checks at load,
    then runs at high privilege over sensitive assets — DRM, key storage,
    biometric/attestation flows. The normal-world Android side reaches them only
    through a narrow command interface across the TrustZone boundary. The bug
    class this research targets is **memory-handling flaws in trustlet command
    handlers**: because a trustlet parses attacker-influenced input from the
    normal world while sitting on the trusted side of the boundary, a parsing or
    bounds bug there can corrupt secure-world state.

    The conceptual obstacle to *finding* such bugs is that the secure world is a
    black box — no debugger, no coverage, signature enforcement on what may run.
    The research's core idea is to **break the trustlet free of the secure
    world**: understand QSEOS well enough to relocate a trustlet into the normal
    world (or emulation), satisfy the syscall services it expects, and then apply
    ordinary coverage-guided fuzzing. The trust assumption being stressed is that
    **trustlet integrity verification plus secure-world isolation make trustlet
    input handling unauditable by an outsider** — which the work shows is false
    given enough reverse engineering. See
    [trust-issues-exploiting-trustzone-tees.md](trust-issues-exploiting-trustzone-tees.md),
    [trustzone-kernel-privilege-escalation.md](trustzone-kernel-privilege-escalation.md),
    and [breaking-samsung-s-arm-trustzone.md](breaking-samsung-s-arm-trustzone.md)
    for adjacent secure-world attack work.

## Walkthrough

High-level reconstruction from the public Check Point Research write-up (Slava
Makkaveev, 2019); methodology only.

1. **Reverse-engineer QSEOS.** The team analyzed Qualcomm's secure-world OS to
   understand how trustlets are loaded, verified, and serviced — the prerequisite
   for running one outside its native environment.
2. **Relocate the trustlet.** Trustlets are dumped from devices and adapted so
   their code/data can execute in the normal world, with the secure-world
   services they depend on (syscalls) stubbed or emulated.
3. **Feedback-based fuzzing.** The relocated trustlets are run under emulation
   with a coverage-guided fuzzer (AFL-style), generating inputs against trustlet
   command handlers and using coverage to steer toward new paths.
4. **Cross-vendor reach.** Because trustlets vary by OEM, the harness was used
   against trustlets pulled from **Samsung, LG and Motorola** devices, surfacing
   bugs in several of them.

??? example "Why move the trustlet at all"
    Conceptually the obstacle and the unlock:

    ```
    on-device:  signed trustlet  -> QSEOS verifies -> runs in secure world (opaque)
    research:   dump trustlet     -> patch/relocate -> run in normal-world emulator
                                                     -> AFL coverage feedback
    ```

    The relocation is what converts an un-instrumentable secure-world binary into
    an ordinary fuzzing target.

!!! warning "Disclosed outcome"
    The research disclosed memory-handling vulnerabilities in multiple Qualcomm
    trustlets (tracked publicly, e.g. **CVE-2019-10574**), reported to and
    patched by Qualcomm. This is presented as defensive research; no exploit
    chain or offsets are reproduced here.

## Detection

- **Trustlet crashes / secure-world resets:** Faults in a trustlet command
  handler triggered from the normal world — abnormal secure-monitor returns or
  TEE resets correlated with specific command inputs — are the observable signal.
- **Anomalous trustlet loads:** Attempts to load modified or downgraded trustlets,
  or signature-verification failures at load, are detectable by QSEOS load-time
  checks and audit logging.
- **Malformed command inputs:** Normal-world clients sending oversized or
  malformed trustlet commands are visible to instrumented client-side drivers.

## Mitigation

- **Apply vendor patches:** Qualcomm fixed the disclosed trustlet vulnerabilities;
  OEMs (Samsung/LG/Motorola) ship them via secure-world component updates —
  keeping TEE firmware current is the primary mitigation.
- **Harden trustlet input handling:** Trustlet developers must bounds-check and
  validate every normal-world-supplied parameter, treating all command input as
  hostile.
- **Enforce load integrity and anti-rollback:** Maintain strict signature
  verification and version anti-rollback so patched-out or downgraded trustlets
  cannot be reloaded (see the TrustZone downgrade-attack class).
- **Reduce trusted footprint:** Keep the set of resident trustlets and their
  exposed commands minimal, and consider privilege-reduction designs such as
  [rezone-disarming-trustzone-with-tee-privilege-reduction.md](rezone-disarming-trustzone-with-tee-privilege-reduction.md)
  to limit blast radius if a trustlet is compromised.

## References

- [The Road to Qualcomm TrustZone Apps Fuzzing — Check Point Research (2019)](https://research.checkpoint.com/2019/the-road-to-qualcomm-trustzone-apps-fuzzing/)
- [Qualcomm Chip Flaws Let Hackers Steal Private Data From Android Devices — The Hacker News (2019)](https://thehackernews.com/2019/11/qualcomm-android-hacking.html)
