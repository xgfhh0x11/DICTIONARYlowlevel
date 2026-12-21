# Indirector

> A high-precision Branch Target Injection attack that reverse-engineers Intel's previously-understudied **Indirect Branch Predictor (IBP)** and uses an *iBranch Locator* to inject attacker-chosen targets into IBP/BTB entries, enabling cross-process and cross-privilege control-flow hijack and ASLR breaks on Raptor/Alder Lake.

## Mechanism

!!! note "Why it works (the boundary that is crossed)"
    Classic Spectre-v2 work targets the Branch Target Buffer ([BTB](spectre-btb.md))
    and Return Stack Buffer. Indirector (Li, Yavarzadeh, Tullsen; UC San Diego,
    USENIX Security 2024) reverse-engineers a separate, richer structure: the
    **Indirect Branch Predictor (IBP)**, the unit that predicts targets of
    indirect branches whose destination is computed at runtime.

    The reverse-engineering exposes the IBP's organization — a set-associative
    predictor with **three history-indexed tables** (global histories of 68,
    132, and 388 bits), each 2-way associative with 512 entries — and, crucially,
    its **index and tag hash functions**. The authors find that part of the tag
    is derived directly (XOR) from program-counter bits. Once the
    index/tag mapping is known, an attacker can deterministically place an entry
    that **aliases** a victim's indirect branch.

    Invariant exploited: the IBP/BTB are **shared and only weakly tagged across
    contexts on affected cores**, so an attacker who can compute the victim's
    IBP set and tag can inject a chosen target. After the victim executes its
    indirect branch (or a `ret`/branch routed through the BTB), it speculatively
    jumps to the attacker's target — a [Spectre-BTB](spectre-btb.md)-class
    transient hijack with far higher precision than brute-force training, and
    enough address leakage to **break ASLR**. This is closely related to
    [Branch History Injection](branch-history-injection.md) but operates on the
    IBP structure rather than only the global history buffer.

## Walkthrough

Conceptual reproduction from the public project page and USENIX paper; no
exploit-grade locator code or offsets are reproduced here.

1. **Locate the victim entry (iBranch Locator).** A two-step tool finds any
   indirect branch in the IBP without prior history knowledge:

```text
step 1 (index):  eviction-based contention -> which IBP set holds the victim
step 2 (tag):    exploit XOR(tag, PC) relationship -> resolve tag aliasing
```

2. **Choose the injection primitive.**

```text
IBP Injection:  locate victim entry, inject an arbitrary target via a
                multi-target indirect branch you control.
BTB Injection:  evict the victim from the IBP so it falls back to the BTB,
                then inject a single target into its BTB entry (needs only
                the index locator -> cheaper).
```

3. **Trigger + leak.** Drive the victim across the boundary so its indirect
   branch consults the poisoned predictor and transiently runs a disclosure
   gadget; recover secret-dependent cache state via
   [Flush+Reload](flush-reload.md). The same precision leaks target addresses
   to defeat ASLR.

??? example "Reported facts (indirector.cpusec.org / USENIX Security 2024)"
    ```text
    Structure:   IBP = 3 tables indexed by 68/132/388-bit global history,
                 2-way, 512 entries/way; tag partly XOR(PC)
    Primitives:  iBranch Locator; IBP Injection; BTB Injection
    Capability:  cross-process & cross-privilege BTI; ASLR break
    Affected:    Intel Raptor Lake and Alder Lake
    Disclosure:  Intel notified Feb 2024; advisory 2024-07-02
    Award:       USENIX Security 2024 Distinguished Paper
    ```

## Detection

- No practical real-time host detector: the attack is local user code, and
  branch-misprediction performance counters are too noisy to single out the
  injection activity.
- Indirect signals: unusually aggressive eviction-set probing / IBP contention
  loops in a process may correlate, but are not specific.
- Posture monitoring is the actionable path — confirm microcode level and that
  IBPB is engaged at the relevant boundaries (see Mitigation).

## Mitigation

- **IBPB at domain crossings.** The paper notes Linux's default `IBPB:
  conditional` only fires on limited transitions (e.g. SECCOMP / restricted
  indirect branches), leaving many same-core crossings exposed; broadening IBPB
  use closes injection but carries overhead (reported up to ~50%).
- **Retpoline / eIBRS** reduce classic BTI exposure; combine with IBPB since the
  IBP/BTB precision here can route around history-only assumptions.
- **Hardware BPU isolation.** Recent Intel designs add Core-ID and
  Privilege-Level fields to prevent aliasing across SMT cores and privilege
  levels; same-core/same-privilege cases still need stronger tagging. Apply the
  latest microcode and follow Intel's 2024-07-02 guidance.

## References

- [Indirector project page (UC San Diego)](https://indirector.cpusec.org/)
- [Indirector: High-Precision Branch Target Injection Attacks Exploiting the Indirect Branch Predictor (USENIX Security 2024)](https://www.usenix.org/conference/usenixsecurity24/presentation/li-luyi)
- [Indirector paper PDF](https://www.usenix.org/system/files/usenixsecurity24-li-luyi.pdf)
