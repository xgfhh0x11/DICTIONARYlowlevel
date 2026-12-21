# FABRICKED: Misconfiguring Infinity Fabric to Break SEV-SNP (CVE-2025-54510)

> A software-only, deterministic attack where a malicious hypervisor corrupts Infinity Fabric routing to drop PSP writes during SEV-SNP init, leaving the Reverse Map Table with insecure defaults and yielding arbitrary read/write inside confidential VMs.

## Mechanism

!!! note "Why the boundary breaks"
    AMD SEV-SNP protects a confidential VM's memory from a malicious hypervisor;
    integrity rests on the **Reverse Map Table (RMP)**, which the **PSP**
    initializes to enforce per-page ownership. FABRICKED (an "XCA"
    interconnect-misconfiguration attack, sibling to BREAKFAST) abuses the fact
    that the hypervisor can corrupt **Infinity Fabric routing rules** and target
    the **IOMMU** so that **PSP writes which should reach DRAM are dropped**
    during SEV-SNP initialization. With those init writes lost, the RMP is left
    with **insecure default entries** that fail to enforce memory access
    controls. The crossed invariant: *the PSP's RMP-initialization writes must
    reliably reach memory* — once the hypervisor can silently drop them, SEV-SNP's
    integrity foundation never gets established. (Contrast BREAKFAST, which
    *redirects* PSP accesses into the Control Fabric; FABRICKED *drops* PSP DRAM
    writes.)

## Walkthrough

Conceptual attack path from the public project page; illustrative, no PoC code.

1. A malicious hypervisor (optionally with malicious UEFI) reconfigures Infinity
   Fabric routing **before** SEV-SNP activation, targeting the IOMMU so PSP
   writes are routed away from DRAM.

2. SEV-SNP initialization proceeds; the PSP's RMP-setup writes are dropped, so
   the RMP retains insecure default entries.

3. With the RMP failing to enforce access control, the attacker achieves
   **arbitrary read/write within the CVM address space** — fully deterministic,
   software-only, no physical access.

!!! warning "Affected parts"
    The authors report Zen 3, Zen 4, and Zen 5 EPYC affected; tracked as
    **CVE-2025-54510**.

## Detection

- **Attestation gating:** Rely on a post-fix attestation chain; a CVM whose RMP
  was never securely initialized cannot be trusted, and software inside the CVM
  cannot self-detect the dropped writes — hence the firmware mitigation.
- **Configuration audit:** Verify Infinity Fabric / IOMMU routing is locked to
  expected values before SEV-SNP activation.

## Mitigation

- **Firmware fix:** AMD security bulletin **AMD-SB-3034** ships firmware patches
  that prevent the routing misconfiguration / ensure PSP init writes reach DRAM.
  Apply the corresponding firmware updates on affected EPYC platforms.

## References

- [Fabricked — XCA project page (CVE-2025-54510)](https://xca-attacks.github.io/fabricked/)
- [FABRICKED paper PDF](https://www.shwetashinde.org/publications/fabricked_usenix26.pdf)
