# UEFI software DMA attack against firmware security (Cr4sh DMA)

> Using a chipset/onboard DMA engine driven entirely by software (no external device), an attacker writes to SMRAM during the early-boot window before TSEG/SMRR locks apply, then disables BIOS flash write protection.

## Mechanism

!!! note "The invariant"
    SMRAM is protected from DMA by **TSEG** (the memory controller refuses DMA to
    the TSEG range) and from cache poisoning by **SMRR** — but only **once those
    locks are applied**, which happens during firmware initialization. The
    invariant defenders rely on is: *SMRAM is DMA-protected before any untrusted
    code runs.* Cr4sh's "software DMA" work shows that if you can run code in an
    early firmware phase (PEI) **before** TSEG/SMRR are locked, you can program an
    on-die DMA-capable engine to write DRAM that will later become SMRAM, or
    target other protected ranges, with no external hardware. The same idea
    generalizes the early-boot pre-IOMMU/pre-lock window
    (`early-boot-dma-attack-on-uefi.md`): DMA happens independently of CPU mode,
    so a write issued before the lock lands in memory the SMI handler will later
    trust.

## Walkthrough

Conceptual path from the public Cr4sh disclosure ("Breaking UEFI security with
software DMA attacks") — already disclosed, illustrative:

1. Obtain early execution (e.g. a PEI-phase implant or a bug in an early module)
   *before* TSEG/SMRR lockdown.
2. Program an integrated DMA-capable controller via software to perform DRAM
   writes targeting the soon-to-be-SMRAM region (or other firmware buffers).
3. Plant code/data that the SMI handler will later execute or trust at ring -2.
4. Pivot from SMM to clear `BIOS_CNTL` flash write protection
   (`spi-flash-bios-write-protection-misconfig.md`) and install an SMM/firmware
   implant — without physical access.

```text
# Conceptual (illustrative; do not weaponize):
# during PEI, before TSEG/SMRR lock:
program_onboard_dma(src=payload, dst=future_smram_phys, len=...)
# later SMI handler executes/trusts the planted bytes -> ring -2
```

!!! warning
    Defensive/educational. The full technical writeup
    (blog.cr4.sh, 2015) is the source of record; treat any reproduction as
    conceptual. The lesson: DMA bypasses CPU-mode checks, so protections that are
    not yet *locked* are not protections.

## Detection

- Verify (CHIPSEC `common.smm_dma`) that TSEG/SMRR DMA protection is configured
  **and locked** early; an unlocked window is the exposure.
- Measured-boot / firmware integrity attestation can catch a resulting implant.

## Mitigation

- Lock TSEG (`TSEGMB`/`BGSM` + lock bits) and SMRR as early as possible and never
  re-open them; minimize code that runs before lockdown.
- Enable IOMMU/VT-d DMA protection during DXE and bridge the pre-IOMMU gap with
  Intel BootGuard/verified boot so no untrusted early code runs.

## References

- [Cr4sh — Breaking UEFI security with software DMA attacks (blog.cr4.sh, 2015)](http://blog.cr4.sh/2015/09/breaking-uefi-security-with-software.html)
- [chipsec.modules.common.smm_dma module — CHIPSEC documentation](https://chipsec.github.io/modules/chipsec.modules.common.smm_dma.html)
