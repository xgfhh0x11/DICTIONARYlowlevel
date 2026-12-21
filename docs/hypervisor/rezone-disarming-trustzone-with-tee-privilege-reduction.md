# ReZone: Disarming TrustZone with TEE Privilege Reduction

> A defensive architecture that shrinks the over-broad privilege of a TrustZone trusted OS — which normally can read and write all secure- and normal-world memory — into sandboxed "zones," so a hijacked trusted OS can no longer pivot to total system compromise.

## Mechanism

!!! note "The trust-boundary assumption being repaired"
    In a classic TrustZone-assisted TEE the secure world runs a monolithic
    **trusted OS** (e.g. OP-TEE) at S-EL1 that has *unrestricted* access to
    **both** secure-world and normal-world physical memory, plus the trusted
    applications (TAs) and, often, the path to the secure monitor (EL3). The
    implicit invariant the platform relies on is "the trusted OS is correct."
    History shows this is unsafe: a single memory-corruption bug in one TA or in
    the trusted OS lets an attacker hijack S-EL1 and then, because of that
    god-mode reach, rewrite REE kernel memory, other TAs, and the monitor.

    ReZone treats this concentration of privilege as the bug *class* to remove.
    It uses **TrustZone-agnostic hardware primitives already present on COTS
    SoCs** — platform memory-protection controllers / secondary (system) MMU
    style gating, distinct from TrustZone's own TZASC — to *interpose* on the
    trusted OS and confine each TA execution context into a **zone** with access
    only to its own private resources. The violated invariant ("trusted OS may
    touch all memory") is replaced with **least privilege**: even a fully
    compromised zone cannot reach REE memory, sibling zones, or EL3. This is a
    pure defensive/architecture entry, not an exploit.

## Walkthrough

High-level reconstruction from the USENIX Security 2022 paper (Cerdeira,
Martins, Santos, Pinto) and its arXiv version; conceptual only.

1. **Problem framing.** The authors survey real TrustZone CVEs and observe a
   recurring exploitation *chain*: bug in a TA or trusted OS component →
   hijack of the trusted OS → use of the trusted OS's unrestricted memory
   access to compromise the rest of the system (REE, monitor, other TAs).
2. **Re-partitioning.** Instead of patching individual bugs, ReZone restructures
   the monolithic secure world. Each protected workload runs inside a **zone**;
   a small, trusted gatekeeper component mediates entry/exit and resource
   assignment.
3. **Hardware confinement.** Using platform primitives orthogonal to TrustZone
   itself, the runtime programs memory access controls so that, while a zone
   executes, the trusted OS view is *narrowed* to that zone's private memory —
   it can no longer name normal-world or sibling-zone pages.
4. **Result.** A compromise that previously escalated from one TA to full system
   control is contained inside its zone.

??? example "What the evaluation showed (representative)"
    - Prototype on the **i.MX 8MQuad EVK**, integrated with **Android** and
      **OP-TEE**.
    - The authors surveyed **80 CVE reports** and estimated ReZone could have
      mitigated roughly **86.84%** of them.
    - Performance was characterized as acceptable for real workloads, including
      DRM-protected video pipelines.

## Detection

ReZone is a *mitigation*, but it also defines what a defender can observe:

- **Containment as a signal.** Under ReZone, an exploit attempt that tries to
  reach out of its zone (touch REE memory, the monitor, or another zone)
  produces a **hardware access fault** instead of silent success — a clear,
  loggable security event rather than an invisible cross-world write.
- **Gatekeeper telemetry.** Zone entry/exit and resource-assignment events flow
  through the trusted mediator, giving a central place to record anomalous TA
  behavior (unexpected zone transitions, repeated faults).
- **For the unmodified baseline**, the paper's own contribution is the insight
  that monolithic trusted-OS compromises are *hard to detect* precisely because
  the trusted OS legitimately has all-memory access — motivating the redesign.

## Mitigation

- **Adopt privilege reduction.** The core defense is architectural: confine the
  trusted OS / TAs with least-privilege zones using existing platform
  memory-protection hardware, as ReZone demonstrates, rather than trusting a
  monolithic secure world.
- **Keep TEE components patched.** ReZone reduces blast radius but does not
  remove the underlying TA/trusted-OS bugs; vendors should still ship fixes for
  the surveyed CVE classes (see [breaking-samsung-s-arm-trustzone.md](breaking-samsung-s-arm-trustzone.md),
  [trustzone-kernel-privilege-escalation.md](trustzone-kernel-privilege-escalation.md)).
- **Minimize the secure world.** Fewer, smaller TAs and a thin monitor reduce
  the attack surface that any zone could be built around — the same minimization
  philosophy seen in security-monitor designs such as
  [sanctum-minimal-hardware-extensions-for-strong-software.md](sanctum-minimal-hardware-extensions-for-strong-software.md)
  and [dorami-privilege-separating-security-monitor-on-risc-v-tees.md](dorami-privilege-separating-security-monitor-on-risc-v-tees.md).

## References

- [USENIX Security '22 — ReZone (presentation page)](https://www.usenix.org/conference/usenixsecurity22/presentation/cerdeira)
- [ReZone paper (USENIX PDF)](https://www.usenix.org/system/files/sec22fall_cerdeira.pdf)
- [arXiv:2203.01025 — ReZone: Disarming TrustZone with TEE Privilege Reduction](https://arxiv.org/abs/2203.01025)
- [Hardwear.io webinar — Disarming TrustZone with TEE Privilege Reduction](https://hardwear.io/webinar/disarming-trustzone-with-TEE-privilege-reduction.php)
