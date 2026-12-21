# Write-What-Where via Type Isolation bypass (Creators Update)

> Morten Schenk's Black Hat USA / DEF CON 25 2017 research showing how generic write-what-where kernel bugs can still be turned into reliable read/write and code execution on Windows 10 Creators Update despite type-isolation and KASLR hardening.

## Mechanism

!!! note "Invariant: a single controlled write should not yield a general R/W primitive"
    Windows 10 introduced mitigations intended to make raw *write-what-where* (WWW) bugs hard to leverage: full-scale kernel KASLR, removal of many kernel-pointer info leaks (e.g. from `NtQuerySystemInformation`), and "type isolation" / object-header changes that separate exploitable control fields from attacker-reachable buffers.

    The research shows the boundary still leaks: certain GDI kernel objects — `Bitmap` (surface) objects and `tagWND` window objects — expose size/pixel-buffer fields that, once corrupted by a single WWW, convert into a *generic* arbitrary read and write primitive. From there, the attacker de-randomizes the page-table base and rewrites a Page Table Entry to defeat SMEP/NX and execute code. The conceptual lesson for defenders: object designs that co-locate a length/pointer field with attacker-influenced data let one narrow write bootstrap a full R/W toolkit, undermining the isolation guarantee.

## Walkthrough

!!! warning "High-level, from the public Black Hat/DEF CON 2017 whitepaper"
    1. Start from a WWW vulnerability (any bug giving "write value V at address A").
    2. Groom the kernel pool so a controllable Bitmap or `tagWND` object sits at a predictable location relative to a second object.
    3. Use the single WWW to corrupt the size field of one Bitmap, so a neighboring Bitmap's pixel-buffer pointer/length can be reached. Reading/writing the first object's pixels now reaches arbitrary kernel memory — a stable arbitrary R/W primitive ("manager/worker" Bitmap pair pattern).
    4. With arbitrary read, walk kernel structures / function pointers to recover the KASLR slide without an info-leak syscall.
    5. De-randomize the page-table self-map base, then use the R/W primitive to flip a PTE so an attacker page becomes executable in ring-0, bypassing SMEP. Redirect a hijacked function pointer to it.
    6. Token-steal or otherwise elevate, then repair corrupted objects to keep the system stable.

## Detection

- **Pool/object integrity anomalies:** GDI bitmap or window objects with implausible size fields, or pixel-buffer pointers aimed into kernel address ranges they should never reference.
- EDR telemetry for **token swaps** on a process whose parent/integrity level shouldn't allow SYSTEM, shortly after GDI-heavy activity.
- Watch for **PTE / page-table self-map writes** and for ring-0 control transfer into non-image, RWX pages (SMEP/CFG violations, integrity-check faults).
- Crash/bugcheck telemetry: corrupted `GDITAG`/win32k pool allocations are a useful forensic signal.

## Mitigation

- Apply OS updates; later Windows 10 releases hardened/relocated GDI object metadata and added Win32k filtering.
- Enable hardware/OS defenses the technique must bypass: **SMEP**, **Kernel CFG**, **HVCI/Hypervisor-protected Code Integrity**, and **type isolation**; HVCI in particular blocks the unsigned ring-0 code-execution step.
- Reduce attack surface with **Win32k syscall filtering / Win32k lockdown** for processes that don't need GDI, shrinking reachability of bitmap/`tagWND` objects.
- Keep KASLR-leak mitigations current; treat any restored kernel-pointer disclosure as a regression.

## References

- [Black Hat USA 2017 whitepaper — Taking Windows 10 Kernel Exploitation to the Next Level (Schenk)](https://blackhat.com/docs/us-17/wednesday/us-17-Schenk-Taking-Windows-10-Kernel-Exploitation-To-The-Next-Level%E2%80%93Leveraging-Write-What-Where-Vulnerabilities-In-Creators-Update-wp.pdf)
- [DEF CON 25 slides (Schenk)](https://media.defcon.org/DEF%20CON%2025/DEF%20CON%2025%20presentations/DEF%20CON%2025%20-%20Morten-Schenk-Taking-Windows-10-Kernel-Exploitation-to-the-next-level-Leveraging-vulns-in-Creators-Update.pdf)
- [GitHub — MortenSchenk/BHUSA2017 whitepaper](https://github.com/MortenSchenk/BHUSA2017)

## See also

- [gdi-bitmap-arbitrary-r-w-primitive.md](gdi-bitmap-arbitrary-r-w-primitive.md)
- [convert-write-where-to-write-what-where-via-gdi-objects.md](convert-write-where-to-write-what-where-via-gdi-objects.md)
- [gdi-ring0-primitives.md](gdi-ring0-primitives.md)
- [access-token-theft-via-arbitrary-kernel-r-w.md](access-token-theft-via-arbitrary-kernel-r-w.md)
