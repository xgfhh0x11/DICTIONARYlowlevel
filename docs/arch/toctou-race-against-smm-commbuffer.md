# TOCTOU race against SMM CommBuffer (VU#434994)

> Many SMI handlers validate the CommBuffer once and then re-read it from the *external* pointer; an attacker racing the handler can change the data between the check and the use to defeat validation.

## Mechanism

!!! note "The invariant"
    The safe pattern for an SMI handler is: validate the CommBuffer lies outside
    SMRAM (`SmmIsBufferOutsideSmmValid`), **copy it into SMRAM-local memory**, and
    then operate *only* on the local copy. The invariant: *every field the handler
    acts on must be the field it validated.* The TOCTOU bug (VU#434994, "multiple
    race conditions due to TOCTOU flaws in various UEFI implementations") arises
    when the handler validates/copies the top-level buffer but then performs
    **subsequent field checks against the original external pointer** rather than
    the local copy. Because the external buffer still lives in attacker-accessible
    DRAM, a second agent (another CPU thread, or a DMA-capable device) can mutate
    those fields *after* the check and *before* the use — a double-fetch. The
    field the handler trusted is no longer the field it uses.

## Walkthrough

NCC Group's analysis of the Intel SPI flash SMM handler (CVE-2022-21198,
INTEL-SA-00688) is the canonical public example:

1. The handler calls `SmmIsBufferOutsideSmmValid` and copies the buffer into an
   internal `SmmSpiFunctionHeader`. So far correct.
2. But the per-subcommand range checks (e.g. `SPI_FUNCTION_FLASH_READ`) validate
   fields via the **external** alias `ExternalSmmSpiFunctionHeader->...` instead
   of the internal copy.
3. A racing agent rewrites `ExternalSmmSpiFunctionHeader->Buffer` /
   `->ByteCount` after the check but before SMM dereferences them.
4. Result: SMM operates on out-of-range pointers → SMRAM corruption / ring -2 exec.

```text
# Conceptual double-fetch in the handler (illustrative):
if (valid(External->ByteCount)) {        // time-of-check (external pointer!)
    ...
    do_io(External->Buffer, External->ByteCount);   // time-of-use, re-fetched
}                                          // attacker mutated it in between
```

Eight subcommands were affected (FLASH_READ/WRITE/READ_SFDP/READ_JEDEC_ID/
WRITE_STATUS/READ_STATUS/GET_REGION_ADDRESS/READ_*_SOFTSTRAP).

!!! warning
    Defensive/educational; reproduce conceptually from the public NCC writeup and
    CERT note only. See `toctou-smm-via-dma.md` for the DMA-driven variant of the
    same race.

## Detection

- Audit SMI handlers for any field access that uses the *external* CommBuffer
  pointer after the initial validation/copy (a double-fetch).
- CHIPSEC SMM fuzzing and differential checks can surface inconsistent behavior.

## Mitigation

- After validating, **copy the whole CommBuffer into SMRAM** and perform *all*
  checks and uses against the local copy — never touch the external pointer again.
- Apply vendor SMM firmware updates (INTEL-SA-00688 et al.).

## References

- [VU#434994 — Multiple TOCTOU race conditions in UEFI implementations (CERT/CC)](https://kb.cert.org/vuls/id/434994)
- [NCC Group — A Race to Report a TOCTOU: Bug Collision in Intel SMM (CVE-2022-21198)](https://www.nccgroup.com/research-blog/a-race-to-report-a-toctou-analysis-of-a-bug-collision-in-intel-smm/)
