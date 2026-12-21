# RingHopper SMM arbitrary code execution (CVE-2021-33625)

> SMI handlers that take a communication buffer via
> `EFI_SMM_COMMUNICATION_PROTOCOL.Communicate()` without re-validating it (or
> validating it once, then racing it via DMA) let an admin-level attacker write
> into SMRAM and execute code in SMM (ring -2).

## Mechanism

!!! note "Validate-once, use-later across the SMM trust boundary"
    SMM is the most privileged x86 mode (ring -2); its code/data live in SMRAM,
    which the OS cannot read or write. SMI handlers receive parameters through a
    shared *communication buffer* that **must lie entirely outside SMRAM** — the
    canonical check is `SmmIsBufferOutsideSmmValid()`. RingHopper-class bugs
    arise when a handler reached through `Communicate()`:

    - never checks that the buffer (or a nested pointer inside it) is outside
      SMRAM, so the OS can hand in an SMRAM/MMIO/kernel address and have the
      handler write fixed/predictable data into it; or
    - checks the buffer once, then the attacker **flips its contents via DMA**
      between the check and the use (a TOCTOU race), defeating validation.

    Either way the invariant *"SMI handlers only operate on attacker-readable
    memory outside SMRAM"* breaks, yielding an SMRAM write primitive and from
    there code execution in SMM — below the OS and Secure Boot.

Found in Insyde firmware (e.g. the `HddPassword` SMM driver) and confirmed
across multiple vendors (Intel, AMI, Dell, Fujitsu, HPE). CVE-2021-33625.

## Walkthrough

Documented defensively from the public CERT/CC and Insyde advisories; no
weaponized chain is provided.

```text
Conceptual path (per the public advisory):
1. Attacker has OS admin / ring 0 (the assumed SMM threat model).
2. Build a comm buffer and call EFI_SMM_COMMUNICATION_PROTOCOL.Communicate()
   targeting the vulnerable SMI handler.
3a. Missing-check variant: supply a nested pointer that overlaps SMRAM; the
    handler writes attacker-influenced data into SMRAM.
3b. TOCTOU variant: pass validation, then use a DMA-capable device to overwrite
    the buffer after SmmIsBufferOutsideSmmValid() but before the handler reads
    it, smuggling an SMRAM-overlapping pointer past the check.
4. The resulting SMRAM write is leveraged to execute code in SMM.
```

Expected result on a vulnerable platform: controlled write into SMRAM and SMM
code execution; on a patched platform the handler rejects the buffer.

## Detection

- Firmware-attestation / CHIPSEC scans for unprotected SMI handlers; SMRAM
  integrity measurement.
- IOMMU (VT-d) DMA-remapping logs / faults can reveal DMA aimed at the comm
  buffer region during SMI.

## Mitigation

- Apply vendor firmware updates; handlers must call `SmmIsBufferOutsideSmmValid()`
  for the buffer **and every nested pointer**, and copy inputs into SMRAM before
  use (defeating the DMA TOCTOU).
- Enable IOMMU/VT-d to constrain DMA against the communication buffer (see
  [TOCTOU SMM via DMA](toctou-smm-via-dma.md)).
- Lock SMRAM and SMRR (see [SMRAM not locked](smram-not-locked.md),
  [SMRR misconfiguration](smrr-misconfiguration.md)).

## References

- [VU#434994 — Multiple race conditions due to TOCTOU flaws in UEFI implementations — CERT/CC](https://kb.cert.org/vuls/id/434994)
- [Insyde SA-2022014 (CVE-2021-33625)](https://www.insyde.com/security-pledge/SA-2022014)
