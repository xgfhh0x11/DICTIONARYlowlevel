# Validate heap integrity
> A Windows exploit-protection mitigation that terminates a process when heap metadata corruption is detected, denying attackers a stable heap to groom.

## Mechanism

!!! note
    The Windows heap manager stores bookkeeping metadata (block headers, sizes, free-list / lookaside links, in-use flags) inline and alongside application data. Many memory-corruption exploits work by **overwriting that metadata** â€” for example, a heap buffer overflow that smashes an adjacent block header, or a manipulated unlink that turns a free-list pointer into an arbitrary-write primitive.

    "Validate heap integrity" raises the protection level of the heap by enabling termination-on-corruption: instead of trusting and using metadata that may have been tampered with, the allocator validates it during allocation/free operations and, on detecting an inconsistency, **fail-closes by terminating the process** (the underlying behavior exposed via `HeapEnableTerminationOnCorruption`). The security value is that a corrupted heap is treated as fatal rather than something the program limps along with: the attacker loses the predictable, repeatedly-manipulable heap state that reliable exploitation depends on. It complements the structural defenses in the NT heap such as safe unlinking and header validation (see `nt-heap`, `heap-entry-unlink`, `nt-heap-unlink`).

## Walkthrough
Conceptual, from Microsoft's Exploit Protection reference. The mitigation "increases the protection level of heap mitigations in Windows, by causing the application to terminate if a heap corruption is detected." Per Microsoft, the included checks are:

- Preventing a HEAP handle from being freed.
- Performing another validation on extended block headers for heap allocations.
- Verifying that heap allocations aren't already flagged as in-use.
- Adding guard pages to large allocations, heap segments, and subsegments above a minimum size.

Logical flow of how it disrupts an exploit:

1. An attacker corrupts heap metadata (e.g. via an overflow into an adjacent header, or a crafted free).
2. On the next allocation/free that touches the affected structures, the heap manager's integrity checks observe the inconsistency (bad header, double-free of a handle, block already in-use, etc.).
3. Rather than continuing with attacker-influenced metadata, the process is terminated â€” converting a potential code-execution primitive into a denial of the exploit.

!!! warning "No audit mode"
    Microsoft notes that **Validate heap integrity has no audit mode** â€” it can only be enforced, not observed silently. Plan a brief compatibility evaluation before broad enforcement on legacy software.

## Detection
- **Crash/termination telemetry.** Processes terminating with heap-corruption status codes (the allocator's fail-closed path) are the visible signal; a sudden spike for one binary often indicates active exploitation attempts or a memory-safety bug being triggered.
- **Windows Error Reporting / EDR.** Correlate termination events with the affected module and input to distinguish an exploit attempt from a benign latent bug.
- **Policy auditing.** Inventory which processes have the mitigation applied (via Exploit Protection / `Set-ProcessMitigation`), since absence of coverage is itself a gap.

## Mitigation
- **Enable via Exploit Protection.** Apply "Validate heap integrity" through Windows Security > App & browser control > Exploit protection, or per-process with PowerShell (`Set-ProcessMitigation`), and deploy at scale via policy/Intune.
- **Default coverage.** Microsoft states this mitigation is already applied by default for 64-bit applications and for 32-bit applications targeting Windows Vista or later; the most at-risk software is legacy applications from Windows XP or earlier, though compatibility issues are rare.
- **Layer with structural heap defenses.** It reinforces, and is reinforced by, NT-heap safe unlinking and metadata checks (`windows-heap-safe-unlinking-bypass`, `nt-heap`, `segment-heap`) and historically by EMET-era mitigations (`emet`).

## References
- [Exploit protection reference â€” Validate heap integrity (Microsoft Learn)](https://learn.microsoft.com/en-us/defender-endpoint/exploit-protection-reference)
