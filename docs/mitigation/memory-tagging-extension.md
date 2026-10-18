# Memory Tagging Extension (MTE)

> Armv8.5-A lock-and-key memory safety: every 16-byte granule of memory carries a 4-bit *allocation tag*, every pointer carries a matching 4-bit *address tag* in its top byte, and a tag mismatch on load/store faults — catching use-after-free and out-of-bounds access probabilistically.

## Mechanism

!!! note "Why the boundary holds"
    MTE turns spatial and temporal memory-safety bugs into *hardware tag-check
    failures*. The architecture maintains two tags that must agree:

    - **Address (pointer) tag** — a 4-bit value carried in the unused **top byte**
      of a 64-bit virtual address (bits 59–56, on top of Top-Byte-Ignore).
    - **Allocation (memory) tag** — a 4-bit value stored *out of band* for every
      aligned **16-byte granule** of tagged memory.

    On every tag-checked load/store the CPU compares the pointer's address tag to
    the granule's allocation tag. **Match → access proceeds; mismatch → a tag
    check fault.** An allocator gives adjacent allocations *different* tags
    (so a linear overflow lands on a mismatched granule) and **re-tags memory on
    free** (so a dangling pointer to freed-then-reallocated memory carries the old
    tag and mismatches). Detection is **probabilistic — roughly 1 in 16** — because
    only 16 tag values exist; the residual ~1/16 collision is the core caveat.

    Reporting has three modes: **synchronous** (fault delivered precisely at the
    faulting instruction, access suppressed), **asynchronous** (fault flagged and
    delivered later, access *completes* — cheaper, less precise), and **asymmetric**
    (sync reads, async writes). MTE composes with — does not replace —
    [PAC](pac.md) and [BTI](arm-branch-target-identification.md).

## Walkthrough

High-level, drawn from public ARM/Linux documentation — not a working exploit.

**1. Tag a region.** The allocator marks pages taggable and assigns tags:

```text
mmap(..., PROT_READ|PROT_WRITE|PROT_MTE, ...)   ; make memory tag-checked
IRG   x0, x0          ; Insert Random tag into pointer's top byte
STG   x0, [x0]        ; STore allocation tag of the granule(s)
LDG   x1, [x0]        ; LoaD a granule's tag (e.g. to compare)
```

**2. Pointer and memory now share a tag.** Normal accesses through `x0` match.

**3. A bug produces a mismatch.** A linear overflow walks `x0` into the *next*
allocation (different tag) or a freed-and-retagged region (stale tag); the
tag-checked access faults instead of silently corrupting memory.

??? example "Linux per-thread configuration"
    Userspace opts in per thread; the kernel selects the reporting mode:

    ```text
    prctl(PR_SET_TAGGED_ADDR_CTRL,
          PR_TAGGED_ADDR_ENABLE | PR_MTE_TCF_SYNC | (mask << PR_MTE_TAG_SHIFT),
          0, 0, 0);
    ```

    Sync faults arrive as `SIGSEGV` with `si_code = SEGV_MTESERR`; async faults as
    `SIGSEGV` with `SEGV_MTEAERR` and `si_addr = 0` (address not recoverable).
    A privileged per-CPU preference lives at
    `/sys/devices/system/cpu/cpu<N>/mte_tcf_preferred`.

## Detection

- **Tag-check-fault crashes.** `SIGSEGV` with `SEGV_MTESERR` (sync) or
  `SEGV_MTEAERR` (async) is the primary high-fidelity signal of a caught memory
  bug. Treat these as security events, not ordinary crashes.
- **Crash telemetry / tombstones.** On Android, MTE crash tombstones record the
  faulting tag vs. expected tag and nearby allocation/free stacks — strong triage
  evidence for UAF vs. overflow.
- **Mode downgrades.** Processes silently falling back to async or *ignore* mode
  (e.g. via per-CPU preference or a missing opt-in) reduce coverage; monitor that
  security-critical services actually run in sync mode.
- **Repeated near-miss faults** from one component suggest an attacker
  brute-forcing tags (see MTE tag brute-force).

## Mitigation

MTE *is* the mitigation; deployment guidance and its known limits:

- **Prefer synchronous mode** for security boundaries — async/asymmetric let the
  offending access complete, leaving an exploitation window (see
  MTE As Implemented).
- **Pair with a tag-aware allocator** (Scudo/hardware-tagged malloc) that assigns
  distinct adjacent tags and retags on free, and keep MTE on for the whole process
  tree, including JIT/`mmap` regions.
- **Residual risk:** ~1/16 tag collision; async deferral; tag-leak and
  tag-brute-force oracles; same-tag confusion within a large allocation. MTE is
  best understood as a strong *probabilistic* defense that complements
  [HWASan](hardware-assisted-addresssanitizer.md)-style testing, not an absolute
  one. Enhanced/MIE deployments raise the bar further
  ([memory-integrity-enforcement-enhanced-mte](memory-integrity-enforcement-enhanced-mte.md)).

## References

- [Linux kernel: Memory Tagging Extension (MTE) in AArch64 Linux](https://docs.kernel.org/arch/arm64/memory-tagging-extension.html)
- [LWN: The Arm64 memory tagging extension in Linux](https://lwn.net/Articles/834289/)
- [LLVM: MemTagSanitizer](https://llvm.org/docs/MemTagSanitizer.html)
