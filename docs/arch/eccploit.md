# ECCploit

> Bypass ECC DRAM against Rowhammer by using the ECC correction *latency* as a timing side channel to discover where to place the three same-word bit flips that produce a silent, undetected corruption.

## Mechanism

!!! note "ECC corrects one, detects two — so aim for three"
    SECDED ECC over a 64-bit word can **correct** any single-bit flip and
    **detect** (but not correct) a double-bit flip; a detected double error
    normally crashes the machine. Three or more flips in the *same* ECC word can
    silently alias to a valid codeword — neither corrected nor detected. So the
    attacker's goal is to engineer **three flips in one word** at attacker-chosen
    positions, which requires knowing the per-position flippability of the target
    word without ever triggering a crash.

    The key primitive is a **timing side channel**: reading a word whose flip was
    *corrected* by ECC takes measurably longer than reading a clean word — on some
    systems up to ~1000x. That timing difference is an oracle that says "this
    single flip happened and was corrected," letting the attacker probe one bit
    position at a time, safely, before assembling a three-flip pattern.

This is a refinement of [Rowhammer](rowhammer.md) and [memory templating](memory-templating.md):
templating is done *through* the ECC correction oracle rather than by observing
data corruption directly. Tracked as CVE-2018-18904.

## Walkthrough

**1. Reverse-engineer the ECC function (physical access phase).** Inject known
errors (e.g. cold-boot transplant, needle probing) to learn the code so flips
can be planned. This is a one-time, per-platform effort.

**2. Single-flip templating via timing.** Arrange the hammer so that the
aggressor and victim words differ in exactly one bit, hammer, then time reads:

```text
for each candidate bit position b:
    set up word so only bit b can flip
    hammer
    t = time_read(victim_word)
    if t >> t_clean:   # correction latency observed
        record b as a flippable, corrected position
```

**3. Assemble three flips.** Combine three independently-confirmed flippable
positions in one ECC word so the corrupted word is a valid (wrong) codeword:

```text
positions {b1,b2,b3} chosen so XOR of their error vectors
hits a different valid codeword -> silent corruption, no crash
```

!!! warning "ECC slows attackers, it does not stop them"
    ECCploit shows ECC is a *speed bump*, not a barrier. It greatly increases the
    work (templating becomes a careful, position-by-position search), and crashes
    are easy to provoke if done naively — but a patient attacker, often via an
    unprivileged remote shell, can still reach a silent flip.

## Detection

- A spike in **corrected-ECC events** in the memory controller's error counters
  (EDAC / MCA) is a strong indicator that someone is probing flippable positions.
- Unexplained machine-check (detected uncorrectable) events clustered in time.

## Mitigation

- **Refresh-rate increase / TRR** to reduce flip availability.
- **Rate-limit or randomize** correction latency so the timing oracle vanishes.
- Treat repeated corrected errors as a security event and isolate the DIMM.

## References

- Cojocar, Razavi, Giuffrida, Bos. *Exploiting Correcting Codes: On the Effectiveness of ECC Memory Against Rowhammer Attacks.* IEEE S&P 2019 — <https://www.vusec.net/projects/eccploit/>
- VUSec. *ECCploit: ECC Memory Vulnerable to Rowhammer Attacks After All.* — <https://www.vusec.net/projects/eccploit/>
