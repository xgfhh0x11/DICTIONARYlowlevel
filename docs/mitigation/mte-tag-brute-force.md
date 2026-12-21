# MTE Tag Brute Force

> ARM MTE's 4-bit tag gives only 16 possible values, so a single illegal access has roughly a 1-in-16 chance of slipping past undetected — the well-known probabilistic limit attackers try to amplify by guessing or learning tags.

## Mechanism

!!! note "Why entropy is the whole story"
    [ARM MTE](arm-memory-tagging-extension.md) stores a **4-bit allocation tag**
    per 16-byte granule and a matching tag in the pointer's top byte; a load/store
    faults only when the two differ. Four bits means **16 possible tag values
    (0–15)** — and in practice one value (often 0) is reserved via the
    `GCR_EL1.Exclude` mask, leaving ~15 usable. Project Zero notes this gives
    "approximately a 1/15 chance of success" for a *random* guess, i.e. a single
    undetected illegal access has roughly a **6–7% probability** of escaping
    detection.

    The defensive property MTE relies on is therefore **tag confidentiality**:
    "confidentiality of tag values is key to the effectiveness of memory-tagging
    as a mitigation." If an attacker can *learn* or *guess* the tag of a target
    granule, they "can directly or indirectly ensure that their invalid memory
    accesses will be correctly tagged, and are therefore not detectable" —
    collapsing the probabilistic defense to near-zero.

    Two factors decide how exploitable the low entropy is:

    - **Repeated attempts.** 1/15 per try is weak only if the attacker gets *many
      independent tries* without consequence. A defense that turns each wrong
      guess into a fatal fault keeps the effective success probability at 1/15.
    - **An oracle.** If a wrong guess is *observable but not fatal*, the attacker
      can probe tags directly rather than blindly guessing.

## Walkthrough

This entry is conceptual — it explains *why* the 4-bit tag is a probabilistic,
not deterministic, defense, and what hardening keeps it strong. No weaponized
chain is given.

**1. The entropy math.** With ~15 usable tags, blind guessing succeeds with
probability `p ≈ 1/15`. Crucially, if every wrong attempt **crashes the process
or thread**, the attacker cannot iterate: expected work per success stays high
and each failure is loud.

**2. Sync mode preserves the invariant; async mode weakens it.** The mode chosen
via `prctl(PR_SET_TAGGED_ADDR_CTRL, ...)` decides whether a wrong guess is an
oracle:

```text
PR_MTE_TCF_SYNC   ->  tag mismatch faults on instruction retirement (SIGSEGV / SEGV_MTESERR)
PR_MTE_TCF_ASYNC  ->  mismatch does not fault immediately; flagged later (SEGV_MTEAERR)
```

??? example "Why async is more brute-forceable"
    Project Zero: in **synchronous** mode "tag check failures result in a hardware
    fault on instruction retirement," so the attacker never observes the result
    of an invalid access — a wrong guess is simply a crash. In **asynchronous**
    mode "tag check failures do not directly result in a fault. The results of
    invalid reads and the effects of invalid writes are architecturally
    observable," which lets an attacker *detect* whether a guess was right and
    thus brute-force or build a tag oracle. Sync-MTE is what the analysis calls
    necessary for "hard deterministic mitigation."

!!! warning "Side channels can leak tags without any guessing"
    Even in sync mode, "Spectre-type speculative side-channels can be used to
    break tag confidentiality" — speculative reads can disclose a granule's tag
    without ever triggering an architectural fault. The 2024 *TikTag* work
    demonstrated practical speculative tag leakage. So tag *secrecy* is not
    guaranteed by sync mode alone; it must be combined with speculation
    hardening.

## Detection

Sync-mode tag faults surface as `SIGSEGV` with `si_code = SEGV_MTESERR`;
async faults as `SEGV_MTEAERR`. A burst of MTE-tagged faults from one process is
a strong signal of probing or a brute-force attempt and is a useful telemetry
hook for a runtime monitor.

## Mitigation

(*What reduces the risk.*) Run security-sensitive code in **synchronous** tag-check
mode so every wrong guess faults instead of leaking; never treat the 4-bit tag as
a deterministic barrier. Reduce tag reuse and exclude predictable values via the
`GCR_EL1` exclude mask, fail-closed on the first MTE fault, and pair MTE with
[ASLR](address-space-layout-randomization.md) and speculation defenses so a tag
guess alone is not enough. See [ARM MTE](arm-memory-tagging-extension.md) for the
base mechanism.

## References

- Project Zero. *MTE As Implemented, Part 2: Mitigation Case Studies.* —
  <https://projectzero.google/2023/08/mte-as-implemented-part-2-mitigation.html>
- Linux kernel docs. *Memory Tagging Extension (MTE) in AArch64 Linux.* —
  <https://docs.kernel.org/arch/arm64/memory-tagging-extension.html>
- *TikTag: Breaking ARM's Memory Tagging Extension with Speculative Execution.* —
  <https://arxiv.org/html/2406.08719v1>
