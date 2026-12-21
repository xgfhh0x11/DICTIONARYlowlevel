# DORAMI: Privilege Separating Security Monitor on RISC-V TEEs

> A defensive design that isolates the RISC-V security monitor from the rest of M-mode firmware using enhanced PMP (ePMP), so a bug in large, vendor-supplied firmware cannot compromise the monitor and all enclaves.

## Mechanism

!!! note "The gap it closes"
    On RISC-V TEEs (e.g. Keystone-style designs), the **security monitor (SM)**
    runs in **machine mode (M-mode)** — the highest privilege — but it shares that
    mode with a large body of firmware, including **third-party vendor code**.
    The "bug class" is an *over-privileged TCB*: because everything in M-mode is
    equally privileged, a single memory-safety bug anywhere in the firmware
    compromises the SM and therefore every enclave it protects. The crossed
    invariant is that the SM's integrity should not depend on the correctness of
    unrelated firmware. DORAMI re-purposes an **existing RISC-V ISA feature —
    enhanced PMP (ePMP)** — to enforce isolation *between* the SM and the
    firmware within M-mode and to mediate the transitions between them, without
    large software changes. It is the first work to demonstrate SM-from-firmware
    privilege separation on a standard RISC-V platform using ePMP.

## Walkthrough

Conceptual design from the USENIX Security 2025 paper.

1. **Threat model.** Untrusted/buggy M-mode firmware (including vendor code)
   attempts to subvert the security monitor.

2. **ePMP partitioning.** DORAMI uses ePMP rules to carve M-mode into a
   protected SM region and a constrained firmware region, so firmware can no
   longer freely read/write SM memory even though both nominally run in M-mode.

3. **Mediated transitions.** Entry/exit between firmware and the SM is funneled
   through controlled gates, preventing the firmware from jumping into arbitrary
   SM code or corrupting SM state.

4. **Result.** Evaluated on a RISC-V board, FPGA cores, and an emulator; the
   authors report no drastic software changes and no large performance penalty.

## Detection

- **TCB audit:** Enumerate what runs in M-mode; any vendor/firmware code sharing
  M-mode with the SM without ePMP separation is the observable risk this design
  removes.
- **Configuration check:** Verify ePMP rules actually isolate the SM region and
  that transition gates are the only entry points.

## Mitigation

- **Adopt the design:** DORAMI *is* the mitigation for the over-privileged-M-mode
  problem — apply ePMP-based privilege separation so a firmware bug cannot reach
  the SM, rather than trusting all M-mode code equally.

## References

- [Dorami project page](https://dorami-riscv.github.io/)
- [Dorami paper (arXiv 2410.03653)](https://arxiv.org/pdf/2410.03653)
