# TOCTOU SMM via DMA (DMA against the communication buffer)

> The DMA-driven variant of the SMM CommBuffer TOCTOU: a DMA-capable device rewrites the communication buffer in DRAM after the SMI handler validates it but before it uses it, winning the race without a second CPU thread.

## Mechanism

!!! note "The invariant"
    The SMI handler's safety depends on the CommBuffer being *stable* between
    time-of-check and time-of-use. A second CPU thread can violate that
    (`toctou-race-against-smm-commbuffer.md`), but so can **DMA**: the CommBuffer
    lives in ordinary DRAM, and a bus-mastering device writes DRAM
    asynchronously, *independently of the CPU running the SMI handler*. The
    invariant "the validated bytes equal the used bytes" is broken by a device
    DMA write landing in the window. Crucially, DMA does not need a free logical
    core and isn't subject to the handler's own serialization — making the race
    arbitrarily winnable if the SMI handler leaves the buffer in DMA-accessible
    memory and re-reads it after validation. SMRR protects SMRAM from DMA, but the
    *CommBuffer* sits outside SMRAM by design, so it remains DMA-reachable.

## Walkthrough

VU#434994 explicitly notes the DMA timing variant: an attacker "can use
well-timed probing to overwrite the contents of [the buffer] with arbitrary
data," and the race "can be invoked from the OS using vulnerable SMI handlers,"
including in early-boot/sleep/recovery phases. Conceptual path (public, patched):

1. Identify a vulnerable SMI handler that re-reads the external CommBuffer after
   validation (a double-fetch).
2. Program a DMA-capable device (or the chipset's own DMA, à la Cr4sh's software
   DMA work, `uefi-software-dma-attack-against-firmware-security.md`) to
   continuously overwrite the CommBuffer fields.
3. Trigger the SMI repeatedly; on some iterations the DMA write lands between the
   check and the use, so SMM acts on attacker-chosen pointers/lengths.
4. Outcome: out-of-range SMM access → SMRAM corruption / ring -2 execution.

```text
# Conceptual: arm device DMA to spam the CommBuffer, then raise SW SMI in a loop
arm_dma_write(commbuffer_phys, malicious_fields);   // asynchronous, continuous
while (1) out(0xB2, subfn);                          // race the validated copy
```

!!! warning
    Defensive/educational; the only safe reproduction is conceptual, from the
    public CERT note. The defense generalizes the CPU-thread case.

## Detection

- Same handler audit as the CPU-thread TOCTOU: any post-validation use of the
  *external* CommBuffer pointer is exploitable by DMA too.
- IOMMU/VT-d event logs showing unexpected device writes to firmware buffers.

## Mitigation

- Copy the CommBuffer into **SMRAM** and use only the local copy (DMA cannot
  reach SMRAM if SMRR/TSEG are configured — see `smrr-misconfiguration.md`).
- Enable and lock IOMMU/VT-d DMA protection over the relevant DRAM ranges.

## References

- [VU#434994 — Multiple TOCTOU race conditions in UEFI implementations (CERT/CC)](https://kb.cert.org/vuls/id/434994)
- [NCC Group — A Race to Report a TOCTOU: Bug Collision in Intel SMM](https://www.nccgroup.com/research-blog/a-race-to-report-a-toctou-analysis-of-a-bug-collision-in-intel-smm/)
