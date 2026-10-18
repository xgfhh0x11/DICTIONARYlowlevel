# Memory Integrity Enforcement (MIE) / Enhanced MTE (EMTE)

> Apple's always-on, synchronous memory-safety architecture (A19, 2025): Enhanced Memory Tagging Extension plus Tag Confidentiality Enforcement, built on secure typed allocators, enforcing spatial and temporal memory safety in hardware across the kernel and key userland surfaces.

## Mechanism

!!! note "Security invariant"
    MIE enforces **tag-matching memory isolation**: every access to a covered allocation is permitted only if the pointer used carries the correct tag for that allocation's current state. Each allocation is assigned a secret tag stored alongside the memory; the pointer carries a matching tag; the hardware compares them on every load/store. Because Apple runs EMTE in **synchronous** mode, a mismatch **faults immediately** at the offending instruction rather than being logged asynchronously — there is no race window in which a bad access completes. This single invariant simultaneously delivers **spatial safety** (an overflow into an adjacent allocation hits a different tag and faults) and **temporal safety** (after free-and-reallocate the memory gets a new tag, so a stale dangling pointer's old tag no longer matches and is rejected).

The bar this raises is foundational: most memory-corruption exploit chains begin by turning a bug into an out-of-bounds write or a use-after-free reallocation. Under MIE those very first steps fault, forcing attackers to confront the defense at the *start* of a chain rather than working around a late-stage mitigation. Apple frames the goal as making spyware-grade exploit development dramatically more expensive, not as perfect safety.

## Walkthrough

MIE composes four mutually reinforcing layers:

1. **Secure typed allocators** (kernel `kalloc_type`; userland `xzone`/libpas-style malloc). These organize allocations by type and size so attackers cannot freely place an object of one type onto memory of another — removing the "precise placement" precondition for type confusion. See `kalloc-type.md` and `kheap-segregation.md`.
2. **Enhanced Memory Tagging Extension (EMTE).** Built on the Arm MTE specification, with the Enhanced variant (specified with Arm, ~2022) designed so MTE can run **all the time** rather than only as a debugging aid. A notable EMTE property: accessing **non-tagged** memory from a tagged region requires knowing that region's tag, closing a gap where attackers could sidestep tagging by steering corruption at untagged allocations.
3. **Synchronous checking.** Tag mismatches abort precisely, so an out-of-bounds or stale access cannot "succeed then get noticed later."
4. **Tag Confidentiality Enforcement.** A set of policies that protect the **secrecy of the tags themselves** — without which an attacker who could *learn* the right tag could forge a matching pointer and pass the check.

!!! note "Tag Confidentiality Enforcement (why it matters)"
    EMTE is only as strong as the unpredictability of its tags. Apple's Tag Confidentiality Enforcement hardens against ways to *leak or predict* tag values, including:

    - **Side channels / speculation:** the design aims to ensure tag values cannot influence speculative execution or timing, so they cannot be recovered through microarchitectural side channels.
    - **Tag prediction:** the pseudo-random tag generator is reseeded frequently so previously observed tags do not predict future ones.
    - **Spectre-V1-style leaks:** type-segregation constraints are leveraged so that speculative-leak primitives become impractical to weaponize against tags.

??? example "Acknowledged limitations / residual bypass classes (per Apple)"
    Apple is explicit that MIE is "not perfect security." Publicly noted residual surfaces include:

    - **Intra-allocation overflows:** corruption that stays *within a single tagged allocation* does not cross a tag boundary and is not caught by tagging alone (these are rare).
    - **Coarse-granularity gaps:** some cross-bucket protections rely on page-granularity (e.g. 16 KB) boundaries rather than per-allocation tags.
    - **Non-tagged memory / globals:** EMTE's protection of non-tagged memory depends on tag knowledge; certain global variables remain a potential vector.

    These are why MIE is deployed as part of defence-in-depth alongside PAC, hardware kernel-text protection, and secure allocators rather than as a sole control.

## Detection

- **Device generation.** MIE with always-on synchronous EMTE is introduced on A19 / A19 Pro-class silicon (iPhone 17 / iPhone Air, 2025). Presence of MIE is therefore tied to supported hardware; older devices rely on allocator hardening plus PAC.
- **Fault telemetry.** Under synchronous EMTE, a tag mismatch produces a precise hardware fault (an MTE tag-check abort) attributable to the faulting instruction and address — a high-fidelity signal of an out-of-bounds or use-after-free access, valuable both as a crash-triage indicator and as exploit-attempt telemetry.
- **Allocator configuration.** Confirming that typed secure allocators (`kalloc_type` in kernel, the tagging userland allocator) are in use indicates the substrate MIE builds on is active.

## Mitigation

- **Run on supported hardware and keep software current** so EMTE remains in synchronous, always-on mode rather than an opt-in/debug configuration.
- **Do not treat tagging as a standalone control.** Combine MIE with pointer authentication (`arm-pointer-authentication.md`, `arm-pacbti.md`), hardware kernel-text lockdown (`ktrr.md`, `ctrr.md`), read-only-after-init data (`read-only-after-init.md`), and heap segregation/typing (`kheap-segregation.md`, `kalloc-type.md`) so that the residual gaps above are covered by other layers.
- **For software authors:** keep field types accurate (a pointer typed as raw data undermines allocator type-segregation), minimize intra-allocation trust boundaries, and treat any tag-check fault in fuzzing/triage as a real memory-safety defect.

!!! note "Relation to baseline MTE"
    MIE is Apple's productized, always-on, confidentiality-hardened deployment of the Arm tagging concept. For the underlying architectural feature and how it is implemented and attacked in the general case, see `arm-memory-tagging-extension.md` and `mte-tag-brute-force.md`.

## References

- [Memory Integrity Enforcement: A complete vision for memory safety in Apple devices — Apple Security Research](https://security.apple.com/blog/memory-integrity-enforcement/)
- [Towards the next generation of XNU memory safety: kalloc_type — Apple Security Research](https://security.apple.com/blog/towards-the-next-generation-of-xnu-memory-safety/)
- [Apple's New Memory Integrity Enforcement — Schneier on Security](https://www.schneier.com/blog/archives/2025/09/apples-new-memory-integrity-enforcement.html)
