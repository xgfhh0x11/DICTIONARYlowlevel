# SoK: Understanding the Prevailing Security Vulnerabilities in TrustZone-assisted TEE Systems
> Systematization of the recurring bug classes that compromise Arm TrustZone TEEs (Qualcomm, Trustonic, Huawei, Nvidia, Linaro), and why the secure world's over-privilege turns small bugs into total compromise.

## Mechanism

!!! note
    This is a **systematization-of-knowledge (SoK)** paper (Cerdeira, Santos, Fonseca & Pinto, IEEE S&P 2020), not a single CVE. Its "mechanism" is a **taxonomy** of *why* TrustZone-assisted Trusted Execution Environments (TEEs) keep falling, derived from publicly documented exploits plus reverse engineering of shipped TEE firmware.

The central invariant the paper highlights: **TrustZone software is the most privileged software on the platform**. The secure monitor runs at EL3 and the trusted OS at S-EL1, with access to *all* physical memory, including the normal-world (Android/Linux) kernel. There is no higher authority to constrain it. Consequently, **a single memory-safety bug in any trusted application (TA) or in the trusted OS escalates to full-system compromise** — the blast radius is the entire device.

The taxonomy groups root causes into three sources:

- **Architectural** — the trust model itself. The TEE is over-privileged; weak or absent isolation *between* TAs; the secure monitor and trusted OS share a single fault domain; design decisions force the normal world to hand raw pointers/parameters across the trust boundary.
- **Implementation (software)** — the recurring memory-safety classes: missing validation of pointers and parameters passed in from the non-secure world (a [time-of-check-time-of-use](../primitive/time-of-check-time-of-use.md)-style trust gap), missing bounds checks, [heap-buffer-overflow](../primitive/heap-buffer-overflow.md), stack overflows, integer issues, and type confusion inside TAs. Critically, the secure world frequently **lacks the exploit mitigations** (ASLR, stack canaries, guard pages, W^X) that the normal-world kernel has had for years.
- **Hardware** — microarchitectural and physical attacks (cache side-channels, fault injection / voltage glitching) that cross the secure/non-secure boundary the architecture assumes is opaque.

!!! warning
    Because TAs validate attacker-controlled input *after* the normal world has already supplied it, a non-secure-world pointer accepted without re-validation can be made to point into secure memory — a confused-deputy write into the most privileged context on the device.

## Walkthrough

(High-level, drawn from the paper's representative categories — see [trust-issues-exploiting-trustzone-tees](../hypervisor/trust-issues-exploiting-trustzone-tees.md) and the Samsung studies for concrete instances.)

1. **Cross-boundary pointer not re-validated.** A TA receives a shared-memory pointer/length from the normal world. If it dereferences or copies without checking the buffer lies in non-secure memory, the attacker redirects it into secure RAM.
2. **Missing bounds check in a TA.** A length field is trusted, producing a heap or stack overflow inside the trusted OS heap — the same bug class as [heap-buffer-overflow](../primitive/heap-buffer-overflow.md), but in a context with no canaries or ASLR to slow exploitation.
3. **No mitigations to climb.** Without stack canaries or randomized layout, a deterministic overwrite of a return address or function pointer yields code execution at S-EL1.
4. **Privilege amplification.** Code running in the trusted OS can map and rewrite normal-world kernel memory (and on some designs reach EL3), converting a TA bug into Android kernel compromise — the inverse of the usual attack direction.

??? example "Representative bug categories the SoK enumerates"
    - Normal-world pointer / parameter validation failures at the SMC / shared-memory boundary.
    - Buffer overflows and integer bugs in widely deployed TAs.
    - Absent exploit mitigations in the trusted OS.
    - Weak isolation allowing one TA to reach another or the trusted OS.
    - Microarchitectural side-channels leaking secure-world secrets.

## Detection

- **Vendor advisory tracking.** Map deployed TEE (QSEE/Kinibi/Beanpod/OP-TEE) to vendor TA/trustlet patch bulletins; the SoK shows the same classes recur across vendors, so triage by class.
- **Static and fuzz analysis of TAs.** The follow-on tooling literature ([teedfuzzer-fuzzing-the-trusted-execution-environment](../hypervisor/teedfuzzer-fuzzing-the-trusted-execution-environment.md), TEEzz, the-road-to-qualcomm-trustzone-apps-fuzzing) shows TA fuzzing surfaces exactly the missing-bounds-check / pointer-validation bugs this SoK catalogs.
- **Boundary instrumentation.** Audit every SMC handler and shared-memory entry point for "does this re-check that attacker-supplied pointers/lengths reference non-secure memory only?"
- **Anomalous secure-world faults.** Unexpected secure-world panics, watchdog resets, or trustlet crash telemetry under untrusted app activity can indicate probing of TA parsers.

## Mitigation

- **Reduce TEE privilege.** The authors' own follow-up [rezone-disarming-trustzone-with-tee-privilege-reduction](../hypervisor/rezone-disarming-trustzone-with-tee-privilege-reduction.md) sandboxes the trusted OS so a TA/TEE bug no longer grants full physical-memory access — directly attacking the over-privilege invariant.
- **Bring normal-world mitigations into the secure world.** Enable stack canaries, ASLR, guard pages, and W^X / execute-never in the trusted OS and TAs.
- **Validate the boundary.** Re-check all normal-world pointers/lengths inside secure handlers; forbid secure code from dereferencing pointers that resolve into secure memory.
- **Isolate TAs.** Enforce per-TA address spaces and least privilege so one compromised trustlet cannot reach others or the trusted OS.
- **Architectural hardening.** Apply ARM mitigations where available ([arm-pointer-authentication](../mitigation/arm-pointer-authentication.md), [arm-memory-tagging-extension](../mitigation/arm-memory-tagging-extension.md)) and constrain side-channel and fault-injection exposure of secure assets.

## References

- [SoK: Understanding the Prevailing Security Vulnerabilities in TrustZone-assisted TEE Systems (oaklandsok.github.io PDF)](https://oaklandsok.github.io/papers/cerdeira2020.pdf)
- [IEEE Xplore: SoK paper (IEEE S&P 2020, doc 9152801)](https://ieeexplore.ieee.org/document/9152801/)
- [Author mirror (INESC-ID): cerdeira-sp20.pdf](https://syssec.dpss.inesc-id.pt/papers/cerdeira-sp20.pdf)
- [ReZone: Disarming TrustZone with TEE Privilege Reduction (arXiv 2203.01025) — same authors, follow-up mitigation](https://arxiv.org/pdf/2203.01025)
