# StickyTags: Efficient and Deterministic Spatial Memory Error Mitigation
> A VUSec design that uses ARM MTE with persistent, per-size-class tags so adjacent objects always differ — turning probabilistic MTE into deterministic detection of bounded buffer overflows, at low overhead.

## Mechanism

!!! note "Invariant: neighboring object slots carry different MTE tags, so a bounded over/underflow always trips a tag-check fault"
    ARM **Memory Tagging Extension (MTE)** stores a 4-bit tag in pointer top-byte and in per-16-byte-granule memory metadata; a load/store faults if pointer tag ≠ memory tag (see `memory-tagging-extension`, `mte-as-implemented`). Conventional MTE allocators (Scudo, MemTagSanitizer) pick *random* tags per allocation, giving only ~1/16 probabilistic detection and paying a re-tagging cost on every alloc/free.

    **StickyTags** (Gorter, Kroes, Bos, Giuffrida — VUSec) makes the guarantee *deterministic* for *bounded* spatial errors. It organizes the heap and stack into **size-class regions** and applies a fixed, repeating tag pattern (round-robin) across the slots of a region. Per the project page, it "tags memory at the first use of an object slot, allowing the tag to persist across the lifetimes of different objects," because "objects always use the same slot size, hence the tag layout in a region is constant."

    The resulting invariant: **adjacent slots always have different tags**. So a contiguous overflow (or underflow) that crosses into a neighbor immediately hits a tag mismatch and faults — deterministically, "bounded by the number of tags times the slot size," rather than probabilistically. Because the tag layout is fixed and tags are not re-rolled on each allocation, the costly per-alloc retagging is avoided.

## Walkthrough

High-level operation, from the public paper/project material:

1. **Size-class layout.** Allocations are routed to regions where every slot is the same size class (a common allocator structure). The stack is similarly partitioned by size class.
2. **Persistent (sticky) tagging.** Each slot's granules are tagged *once*, the first time the slot is used, following a deterministic pattern so that consecutive slots differ. The tag "sticks" and is reused by future objects of that size class in that slot — no retag on free/realloc.
3. **Pointer tagging.** Pointers handed out carry the slot's tag in their top byte; in-bounds accesses match, so they run at native MTE speed.
4. **Deterministic spatial catch.** A linear over/underflow leaves the object's slot and lands in an adjacent slot whose tag differs by construction → hardware tag-check fault.

Reported overhead on a Google Pixel 8 Pro (SPEC CPU2006): heap ~3.1% (vs Scudo ~5.8%), stack ~1.2% (vs MemTagSanitizer ~15.2%), combined ~4.0% (vs ~20.2%) — and it fully mitigated 7 of 8 spatial CVEs in a prior probabilistic-MTE evaluation. Published at **IEEE S&P 2024**.

!!! warning "Spectre-MTE: random tagging can be defeated by speculative probing"
    A second contribution is an attack motivation, not just a defense. The authors show **random-tagging MTE is weaker than assumed**: an attacker can "deduce whether or not a tag check results in a violation" through contention-based / speculative side channels, leaking tags and undermining the 1/16 probabilistic model of Scudo / MemTagSanitizer. StickyTags' *deterministic* adjacency guarantee is the response — there is no per-object random tag for the attacker to probe and learn.

??? example "What an attacker must do against StickyTags"
    - **Non-adjacent / unbounded jumps:** a write that skips past the neighboring (differently-tagged) slot to a *same-tag* region could evade the spatial check — so coverage is "bounded by number of tags × slot size," not unlimited range.
    - **Intra-object overflows:** corruption that stays *within* one object's slot is not a spatial neighbor crossing and is not caught.
    - **Tag side-channels:** because the layout is deterministic, the attacker gains nothing from probing it; the speculative-probing weakness that breaks random MTE does not apply.

## Detection

!!! note "Confirm MTE is engaged and tag-check faults are surfaced"
    - **Hardware/OS support:** StickyTags requires ARMv8.5 MTE-capable silicon with MTE enabled (e.g., Pixel 8/8 Pro class). Verify `HWCAP2_MTE` and that the allocator/runtime requested synchronous (or asymmetric) tag checking — synchronous mode is what gives precise, immediate faults.
    - **Fault telemetry:** MTE violations raise a tag-check fault delivered as `SIGSEGV` with `SEGV_MTESERR` (sync) / `SEGV_MTEAERR` (async). Crash-reporting / EDR that captures these from a hardened binary is a direct out-of-bounds detection signal — distinguish from ordinary segfaults by the `si_code`.
    - **Build attestation:** confirm binaries were compiled/linked against the StickyTags allocator + MTE instrumentation (research prototype on GitHub) rather than a stock random-tagging MTE allocator, since the *deterministic* property comes from the layout, not MTE alone.

## Mitigation

!!! note "Deploying deterministic-tag spatial protection, and its limits"
    - **Enable on MTE hardware:** adopt a deterministic / size-class-region tagging allocator (StickyTags-style) plus MTE in **synchronous** mode for security-critical processes; async mode trades precision for speed. Pair with the OS allocator's MTE support.
    - **Why prefer deterministic over random tagging:** random per-alloc MTE is only probabilistic and, per the paper, learnable via speculative probing; deterministic adjacency removes both weaknesses while keeping overhead ≤ ~4% on SPEC CPU2006.
    - **Combine layers:** StickyTags addresses *spatial* (bounded over/underflow) errors. Add temporal-safety measures (allocator quarantine, init-on-free) for use-after-free (`use-after-free`), plus stack canaries (`stack-canaries`) and the broader MTE family (`arm-memory-tagging-extension`, `mte-as-implemented`).
    - **Known caveats:** coverage is *bounded* (a large enough skip can reach a same-tag region — see Walkthrough); intra-object overflows are not caught; it depends on MTE-capable hardware and correct synchronous-check configuration. StickyTags is a research prototype, not a shipping OS default.

## References

- [StickyTags project page — VUSec](https://www.vusec.net/projects/stickytags/)
- [Sticky Tags: Efficient and Deterministic Spatial Memory Error Mitigation using Persistent Memory Tags (PDF) — Project Theseus](https://project-theseus.nl/publication/2024/sticky-tags/sticky-tags.pdf)
- [Sticky Tags — IEEE Xplore (IEEE S&P 2024)](https://ieeexplore.ieee.org/document/10646704)
- [vusec/stickytags — GitHub](https://github.com/vusec/stickytags)
