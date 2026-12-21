# SMRAM write via SMM memory corruption (Binarly Gigabyte/Dell SMRAM-write advisories)

> A class of SMI-handler bugs where an attacker-controlled pointer or length lets ring-0 code write *into* SMRAM, corrupting SMI handler state and escalating to ring -2 code execution.

## Mechanism

!!! note "The invariant"
    SMRAM is meant to be a one-way trust boundary: ring-0 software may *request*
    SMM services through a communication buffer, but it must never be able to
    write the SMI handler's own private memory. An SMI handler receives
    attacker-influenced inputs (the CommBuffer, or CPU registers like `RBX`/`RCX`
    saved in the SMM save-state). If the handler dereferences one of these as a
    destination pointer **without validating that the target lies outside SMRAM**,
    the attacker chooses a destination *inside* SMRAM. The invariant
    "non-SMM code cannot write SMRAM" is broken not by defeating the hardware
    range protection, but by getting the trusted handler to perform the write on
    the attacker's behalf — a confused-deputy write-what-where landing in ring -2.

## Walkthrough

Public Binarly advisory BRLY-DVA-2025-008 (CVE-2025-7026), Gigabyte SMM module —
representative, already-disclosed, illustrative only:

1. Attacker triggers the software SMI with `SwSmiInputValue = 0xB2` (write to
   APMC port 0xB2 with the right value in `AL`).
2. The handler reaches `CommandRcx0`, which treats the value in the **RBX**
   register (from the SMM save-state, attacker-controlled) as a pointer **without
   validating it is outside SMRAM**.
3. Magic-value checks (`'$DB$'` / `'2DB$'`) exist but do not constrain the
   destination; the handler then writes structure fields — `RbxRegister->Count`,
   `->Signature`, `->MajorRev`, `->Length` — through that pointer.
4. By pointing RBX inside SMRAM, the attacker obtains an arbitrary SMRAM write,
   corrupting handler state and reaching SMM (ring -2) code execution.

```text
# Conceptual trigger (illustrative, do not weaponize):
mov al, <subfunction>
mov rbx, <attacker pointer into SMRAM>   ; passed via SMM save-state
out 0xB2, al                              ; raise SW SMI 0xB2
```

Binarly's companion Dell advisories (e.g. BRLY-DVA-2024-022) cover the same bug
class — SMRAM write/read via unvalidated pointers in AMI-based SMM modules.

!!! warning
    Defensive/educational. Build only on the published advisory text. The takeaway
    is the *class* — unvalidated save-state/CommBuffer pointers used as SMRAM
    write destinations — not a turnkey chain.

## Detection

- Static analysis of SMM modules (efiXplorer/Binarly-style) for SMI handlers that
  use save-state register values or CommBuffer pointers as write destinations
  without an `SmmIsBufferOutsideSmmValid`-style check.
- CHIPSEC `tools.smm.smm_ptr` fuzzing of SW SMI inputs can surface SMRAM
  corruption.

## Mitigation

- Validate **every** attacker-influenced pointer against the SMRAM range
  (`SmmIsBufferOutsideSmmValid`) before any read/write; reject overlaps.
- Apply vendor firmware updates (Gigabyte/Dell patched these advisories).
- Lock SMRAM (`smram-not-locked.md`) and SMRR so corruption can't be combined
  with re-mapping tricks.

## References

- [Binarly BRLY-DVA-2025-008 — Gigabyte SMM memory corruption (SMRAM write)](https://www.binarly.io/advisories/brly-dva-2025-008)
- [Binarly BRLY-DVA-2024-022 — Dell SMM memory corruption (SMRAM write)](https://www.binarly.io/advisories/brly-dva-2024-022)
