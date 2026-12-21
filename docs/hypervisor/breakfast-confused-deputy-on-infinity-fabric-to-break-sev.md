# BREAKFAST: Confused Deputy on Infinity Fabric to Break SEV-SNP

> An interconnect-misconfiguration confused-deputy attack: by overlapping hypervisor-controlled data with benign PSP accesses, the attacker tricks AMD's Platform Security Processor into issuing privileged Control-Fabric reads/writes, breaking SEV-SNP guarantees.

## Mechanism

!!! note "Why the boundary breaks"
    AMD SEV-SNP is meant to protect a confidential VM's memory **even from a
    malicious hypervisor**, with the **Platform Security Processor (PSP)** as the
    trusted root. BREAKFAST is one of the "XCA" (cross-component) attacks on
    AMD's **Infinity Fabric** interconnect. Two on-chip components expose **1 MB
    windows of the Control Fabric** via `FASTREGCNTL`/`FASTREG` registers. By
    overlapping hypervisor-controlled data with otherwise-benign PSP DRAM
    accesses, the attacker tricks the PSP into positioning that window and then
    performs arbitrary Control-Fabric reads/writes **with PSP privilege**. The
    PSP becomes a *confused deputy*: it carries out privileged interconnect
    operations on the attacker's behalf, defeating the hypervisor restrictions
    that SEV-SNP's integrity relies on. The crossed invariant: *the PSP's
    privileged fabric accesses must not be steerable by hypervisor-controlled
    memory layout.*

## Walkthrough

Conceptual attack path from the public project page; illustrative, no PoC code.

1. A malicious hypervisor configures memory so that hypervisor-controlled data
   overlaps a benign PSP DRAM access region.

2. The attacker uses the `FASTREGCNTL`/`FASTREG` window mechanism to make the PSP
   position a 1 MB Control-Fabric window where the attacker wants.

3. With the PSP now reading/writing the Control Fabric at attacker-chosen
   addresses, the authors demonstrate (a) **forging cryptographic attestations**
   by manipulating platform configuration, and (b) **enabling debug mode on
   production CVMs / disabling the IOMMU** so any DMA-capable device can freely
   access CVM memory.

!!! warning "CVE attribution"
    The authors assign **CVE-2025-61971 / CVE-2025-61972** (Zen 4 EPYC 9334 and
    Zen 5 EPYC 9135) to BREAKFAST. The aliased "CVE-2025-54510" belongs to the
    sibling attack FABRICKED, not BREAKFAST.

## Detection

- **Platform attestation:** Defenders should treat attestation reports as
  authoritative only after the firmware fix; forged attestations are by design
  hard to detect from software alone, which is why the mitigation is firmware.
- **Configuration audit:** Verify IOMMU is enabled and debug mode is disabled on
  production CVMs.

## Mitigation

- **Firmware fix:** AMD security bulletin **AMD-SB-3030** ships firmware that
  closes the Control-Fabric window abuse. Apply the corresponding PSP/firmware
  updates on affected EPYC parts.

## References

- [BreakFAST — XCA project page](https://xca-attacks.github.io/breakfast/)
- [BREAKFAST paper (IEEE S&P 2026)](https://www.shwetashinde.org/publications/breakfast_oakland26.pdf)
