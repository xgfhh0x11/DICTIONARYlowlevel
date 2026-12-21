# CommBuffer / SMM pointer not-in-SMRAM (confused deputy)

> An SMI handler that fails to validate the CommBuffer — or a *nested* pointer inside it — against SMRAM lets ring-0 code coerce the handler into reading or writing its own protected memory, turning SMM into a confused deputy.

## Mechanism

!!! note "Why it works — SMM trusts a pointer that lives in attacker-controlled memory"
    System Management Mode (SMM) is the most privileged x86 execution context. Its code and data sit in **SMRAM**, locked away from the OS. To accept work from the OS, an SMI handler reads a shared **Communication Buffer (CommBuffer)** that, by design, lives *outside* SMRAM in OS-accessible memory.

    The platform invariant is: *an SMI handler must never dereference an OS-supplied pointer that aims into SMRAM.* EDK2 provides `SmmIsBufferOutsideSmmValid(Address, Size)` to enforce it. The classic confused-deputy bug is that a handler validates the **outer** CommBuffer but then treats a field inside it as a pointer (a *nested pointer*, e.g. `CommBuffer->BufferPtr` of length `CommBuffer->BufferSize`) and dereferences it **without** validating that pointer against SMRAM. The attacker simply points that field into SMRAM. When the handler "writes its output," it overwrites SMRAM — arbitrary write into the most privileged context — and when it "reads its input," it leaks SMRAM contents back out.

    Two refinements appear in disclosed bugs. First, even a present check can be wrong: validating a size field only against zero (rather than an expected fixed value) still allows oversized writes. Second, validation must use the **local copy** of fields, not the external buffer: in a TOCTOU variant the attacker mutates the CommBuffer between the check and the use. The defensive rule is the same: copy in, validate the copy, then act only on the copy.

## Walkthrough

The illustrative pattern below follows public EDK2/firmware analysis (NCC Group, SentinelOne). It shows the *correct* check and a representative *missing* nested check — not a weaponized handler.

A handler first validates the outer buffer:

```c
// Correct: outer CommBuffer is checked before any use
if (!SmmIsBufferOutsideSmmValid ((UINTN)CommBuffer, TempCommBufferSize)) {
  return EFI_SUCCESS;   // refuse: buffer overlaps SMRAM
}
```

The bug appears when a nested pointer is dereferenced unchecked:

```c
typedef struct {
  UINTN   OpCode;
  UINT8  *BufferPtr;   // attacker-controlled, points anywhere
  UINTN   BufferSize;  // attacker-controlled
} SMM_REQUEST;

SMM_REQUEST *Req = (SMM_REQUEST *)CommBuffer;   // outer buffer was validated

// MISSING: SmmIsBufferOutsideSmmValid((UINTN)Req->BufferPtr, Req->BufferSize)
CopyMem (Req->BufferPtr, InternalSmramSecret, Req->BufferSize);  // leaks/overwrites SMRAM
```

Expected attacker outcome: by setting `BufferPtr` into SMRAM, the `CopyMem` becomes an arbitrary SMRAM read or write primitive, depending on copy direction — i.e. SMM privilege escalation from ring 0.

The robust form validates **every** pointer with the expected size, and operates on a local snapshot:

```c
SMM_REQUEST Local;
CopyMem (&Local, CommBuffer, sizeof (Local));            // snapshot
if (!SmmIsBufferOutsideSmmValid ((UINTN)Local.BufferPtr, Local.BufferSize)) {
  return EFI_SUCCESS;                                     // refuse nested overlap
}
if (Local.BufferSize != EXPECTED_SIZE) return EFI_SUCCESS; // size must match, not just != 0
```

## Detection

- **Static analysis of firmware.** Disassemble SMM drivers (e.g. with IDA + HexRaysCodeXplorer / HexRaysPyTools) and flag SMI handlers that dereference a CommBuffer field as a pointer without a corresponding `SmmIsBufferOutsideSmmValid()` call on that nested pointer.
- **CHIPSEC.** Use the `smm_dma` module to confirm SMRAM/TSEG DMA protection, and the `smm` / `smm_ptr` modules to fuzz SMI pointer arguments and surface handlers that fault or write where they should not.
- **WSMT flag.** Check the Windows SMM Security Mitigation Table for `COMM_BUFFER_NESTED_PTR_PROTECTION`; treat its absence as a risk signal (presence alone is not a guarantee).

## Mitigation

!!! warning "Validate the local copy of every pointer, with the expected size"
    - Call `SmmIsBufferOutsideSmmValid()` on the **outer CommBuffer and on each nested pointer**, using a length you control, before any dereference.
    - **Copy the CommBuffer into SMRAM first**, then validate and use only the local copy — this closes both the nested-pointer and the TOCTOU windows.
    - Compare size fields against the **expected fixed value**, not merely against zero.
    - On AMI firmware, prefer the platform's `AMI_SMM_BUFFER_VALIDATION_PROTOCOL` for consistent checks; apply vendor BIOS updates (e.g. Intel advisories such as INTEL-SA-00688 / CVE-2022-21198 for related SMM CommBuffer fixes).

See also: [Binarly SMM callout class](binarly-smm-callout-class.md) for adjacent SMM trust-boundary failures.

## References

- [NCC Group — A Race to Report a TOCTOU: Analysis of a Bug Collision in Intel SMM](https://www.nccgroup.com/research-blog/a-race-to-report-a-toctou-analysis-of-a-bug-collision-in-intel-smm/)
- [SentinelOne Labs — Zen and the Art of SMM Bug Hunting: Finding, Mitigating and Detecting UEFI Vulnerabilities](https://www.sentinelone.com/labs/zen-and-the-art-of-smm-bug-hunting-finding-mitigating-and-detecting-uefi-vulnerabilities/)
