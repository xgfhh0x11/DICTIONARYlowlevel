# virtCCA: Virtualized Arm Confidential Compute Architecture with TrustZone

> A research design that emulates Arm's Confidential Compute Architecture (CCA) — normally provided by the Armv9 Realm world — on top of existing TrustZone hardware, enabling confidential VMs on today's Arm SoCs.

## Mechanism

!!! note "Concept / boundary"
    Arm CCA isolates *confidential VMs* (cVMs) from an untrusted hypervisor using a new hardware
    "Realm" world, but CCA silicon is not yet broadly available. **virtCCA** (arXiv 2306.11011)
    re-creates CCA's protection model using the mature **TrustZone** secure world instead.

    The security boundary virtCCA enforces is the same one CCA targets: a cVM's memory and state
    must remain confidential and integrity-protected even against a malicious normal-world
    hypervisor/OS. virtCCA realizes this with a **TrustZone Management Monitor** that owns cVM
    isolation and lifecycle, plus KVM enhancements to launch and run confidential VMs.

Conceptually this is a *defensive* architecture paper, not a vulnerability: it shows that the
CCA security contract (untrusted-hypervisor threat model, attested cVMs) can be satisfied on
platforms with the Secure EL2 (S-EL2) extension, and even on earlier platforms lacking S-EL2,
while staying API-compatible with the CCA specification.

## Walkthrough

!!! note "High-level design"
    1. **Reuse TrustZone as the trusted base.** The secure world hosts a management monitor that
       mediates memory ownership between the cVM and the untrusted hypervisor.
    2. **Mirror the CCA software stack.** virtCCA implements the CCA firmware/monitor interfaces
       so unmodified guest images can run as confidential VMs.
    3. **Use S-EL2 where present.** On Armv8.4+ with S-EL2, secure-world virtualization isolates
       cVMs efficiently; an EL3-based variant supports older platforms.
    4. **Attest and run.** cVMs are launched, measured, and isolated from the normal-world
       hypervisor, with reported overhead under ~29.7% on I/O-intensive S-EL2 workloads.

## Detection

!!! note "Relevance to defenders"
    This entry is an architecture, so "detection" is about *assurance* rather than attack signals:
    - Verify that confidential workloads run under an attested cVM monitor, not a plain VM.
    - Audit the TrustZone management-monitor TCB and S-EL2 configuration for the platform.

## Mitigation

!!! note "Hardening / takeaways"
    - **Treat the management monitor as critical TCB.** Its compromise breaks all cVM isolation;
      keep it minimal and audited (cf. privilege-reduction work such as
      [ReZone](rezone-disarming-trustzone-with-tee-privilege-reduction.md)).
    - **Prefer hardware CCA when available;** virtCCA is a transitional design that inherits
      TrustZone's threat surface.
    - **Require attestation** before trusting a confidential VM's measurements.

## References

- [arXiv:2306.11011 — virtCCA: Virtualized Arm Confidential Compute Architecture with TrustZone](https://arxiv.org/abs/2306.11011)
