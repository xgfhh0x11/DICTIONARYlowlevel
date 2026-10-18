# PaX UDEREF

> PaX/grsecurity mechanism enforcing user/kernel address-space separation in software: the kernel cannot directly dereference userland pointers, defeating ret2usr/ret2dir even on CPUs without SMAP.

## Mechanism

!!! note
    UDEREF enforces the invariant that *"the kernel cannot directly dereference
    userland pointers"* without an explicit, checked access path. Most kernel
    exploits at some point trick supervisor-mode code into reading from or
    jumping to attacker-controlled **user** memory (the ret2usr family). UDEREF
    removes that capability structurally: while running in the kernel, userland
    is made unreachable, so a corrupted kernel pointer that aims at a user
    address faults instead of landing on attacker data. It is the software
    forerunner of hardware [SMAP](supervisor-mode-access-prevention.md) (and ARM
    PAN).

## Walkthrough

Implementation differs by architecture (per the PaX code analysis):

- **i386**: uses **segmentation** — separate segment descriptors for kernel and
  user space, with segment-register restrictions that *"prevent cross-boundary
  memory access."* Deployed alongside KERNEXEC for full address-space
  isolation.
- **amd64**: segment limits no longer protect, so UDEREF maintains **separate
  per-CPU page directories** — documented as `cpu_pgd[NR_CPUS][2][PTRS_PER_PGD]`
  — one for kernel context and one for user context, so the two mappings are
  *"completely separated, unable to cross-reference"* each other. On Sandy
  Bridge and later it uses **PCID** tagging (`PCID_KERNEL=0`, `PCID_USER=1`) to
  switch contexts without full TLB flushes. Two strengths are documented:
  - **WEAKUDEREF**: keeps a userland shadow in the kernel pgd but marks it
    `_PAGE_NX` (non-executable).
  - **STRONGUDEREF**: fully separate pgds; user mappings are simply absent from
    the kernel context.

```text
# conceptual outcome UDEREF guarantees, in kernel context
user address range  ->  not present (STRONG) or NX-only (WEAK)
=> kernel deref/exec of a user pointer faults instead of using attacker data
```

Note the structural similarity to upstream [KPTI](kpti.md): both rely on
separate page tables for user vs. kernel context, though their primary goals
(self-protection vs. Meltdown mitigation) differ.

## Mitigation

UDEREF *"defeats ret2usr/ret2dir by preventing kernel code from executing or
accessing userland instructions/data."* Relative to upstream it corresponds to
[SMAP](supervisor-mode-access-prevention.md) (data side) and PXN/PAN, but
provides the guarantee in software where the hardware feature is absent; the
2017 UDEREF revision additionally *"leverages SMAP for performance."* It pairs
naturally with [PaX KERNEXEC](pax-kernexec.md) (execution side) and is one of
the published defenses that the ret2dir physmap-synonym
technique was specifically shown to bypass — motivating
[eXclusive Page Frame Ownership](exclusive-page-frame-ownership.md) as the
complementary fix.

## References

- PAX_MEMORY_UDEREF code analysis (grsecurity-101-tutorials, hardenedlinux)
- [PaX: Twelve Years of Securing Linux (grsecurity)](https://pax.grsecurity.net/docs/PaXTeam-LATINOWARE12-PaX-linux-security.pdf)
- [ret2dir: Rethinking Kernel Isolation (USENIX Security 2014)](https://cs.brown.edu/~vpk/papers/ret2dir.sec14.pdf)
