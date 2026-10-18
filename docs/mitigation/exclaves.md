# Exclaves (secure execution domains)

> Apple's Exclaves (surfacing in iOS 17) split sensitive resources into hardware-isolated domains that the XNU kernel cannot access even when fully compromised, refactoring XNU toward a microkernel-with-secure-monitor model.

## Mechanism

!!! note "Bug class / invariant"
    Historically, compromising the XNU kernel meant compromising *everything* the kernel
    could touch. Exclaves break that by enforcing the invariant that **certain resources
    live in domains the kernel cannot reach — even with full kernel R/W.** Exclaves are
    predefined at build time, identified by name/id, organized into domains, and isolated
    from XNU using **enclave-specific page types enforced by the Secure Page Table Monitor
    (SPTM)** — hardware-backed memory protection introduced around the A15/iOS 17 era. A
    new **Secure Kernel (SK)** (with seL4-like IPC and a "cL4" lineage) executes exclave
    services; XNU communicates only over constrained secure channels (e.g. Tightbeam, via
    an `xnuproxy` handler). The result moves trust *below* the monolithic kernel: even a
    kernel-level attacker cannot directly read/modify exclave-protected state.

## Walkthrough

High-level, conceptual (from public reverse-engineering / reporting):

1. At build/boot, sensitive resources are partitioned into named exclave domains, with
   SPTM tagging their pages as enclave-specific (inaccessible to XNU).
2. The Secure Kernel initializes and hosts exclave services.
3. XNU needs an operation on protected state and sends a request over a secure channel
   (Tightbeam / xnuproxy) rather than touching the memory directly.
4. An attacker fully compromises XNU and attempts to read or patch the protected resource.
5. SPTM denies XNU's access to the exclave pages; the attacker can only issue constrained
   IPC requests, not arbitrarily manipulate the protected domain.

!!! warning
    Exclaves are an evolving architecture documented largely through reverse engineering;
    exact boundaries and threat model continue to be analyzed publicly. They raise the cost
    of post-kernel-compromise attacks but are not a panacea.

## Detection

- Largely preventive/hardware on Apple platforms; little host-visible telemetry.
- Integrity/attestation of SPTM/Secure Kernel via Apple's secure boot is the practical assurance.

## Mitigation

- The architecture itself is the mitigation: keep devices on supported hardware (A15+) and
  current iOS/macOS so SPTM/Secure-Kernel protections apply.
- Combine with [CTRR](ctrr.md), PPL/SPTM code integrity, and
  [ARM Pointer Authentication](arm-pointer-authentication.md) for layered defense.

## References

- [How Apple rearranged its XNU kernel with security exclaves (The Register)](https://www.theregister.com/security/2025/03/08/how-apple-rearranged-its-xnu-kernel-with-security-exclaves/)
- [Modern iOS Security Features – A Deep Dive into SPTM, TXM, and Exclaves (arXiv 2510.09272)](https://arxiv.org/pdf/2510.09272)
