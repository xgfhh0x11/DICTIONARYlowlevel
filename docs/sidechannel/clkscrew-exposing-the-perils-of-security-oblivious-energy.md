# CLKSCREW: Exposing the Perils of Security-Oblivious Energy Management

> Software-controlled DVFS (frequency/voltage scaling) is pushed past safe operating limits to fault TrustZone computations — extracting an AES key and loading a self-signed app — with no physical access or fault-injection hardware.

## Mechanism

Modern SoCs expose Dynamic Voltage and Frequency Scaling (DVFS) to software so the OS can trade performance for energy. On the studied Qualcomm Snapdragon 805 (Nexus 6), the frequency PLL and the voltage regulator (PMIC) are reachable from the (non-secure-world) kernel through `cpufreq`-style register writes. Crucially, these regulators are **shared between the non-secure world and the TrustZone secure world** and are not bounded to vendor-validated operating points.

!!! note
    Digital logic is correct only while each clock period exceeds the worst-case combinational propagation delay (Tclk > Tpath). Propagation delay grows as voltage drops and shrinks as frequency rises. By **overclocking the target core** (shortening Tclk) or **undervolting** it (lengthening Tpath) just past the margin, an attacker forces a *timing violation*: some flip-flops latch before their inputs settle, producing a transient bit flip in an otherwise correct, software-isolated computation. Because the attacker also controls the OS scheduler and the regulators, the glitch can be steered onto a specific instruction in a victim TrustZone routine — converting a side channel into a precise, software-only **fault-injection** primitive across the secure boundary.

## Walkthrough

The attack profiles the glitch, then aims it at a secure-world target.

1. **Find the fault region.** The Nexus 6 advertises 15 official Operating Performance Points (frequency/voltage pairs). Probing beyond them reveals large regulator settings the hardware accepts but the vendor never validated — the regime where timing faults occur.
2. **Calibrate.** Pin the attack thread and the victim thread to cores, raise the victim core's frequency (or drop its voltage) for a short, timed window, and search the (duration, timing offset) parameters that flip one byte of intermediate state without crashing.
3. **Aim.** Use a precise delay loop to align the glitch window with the targeted instruction inside the TrustZone call.

??? example "Attack 1 — AES-256 key extraction via differential fault analysis"
    The glitch is timed to corrupt one byte of an intermediate AES round, the classic precondition for differential fault analysis (DFA).

    - A single one-byte fault landed in the intended round roughly **60%** of the time.
    - About **20 attempts** were needed on average to produce one usable one-byte fault.
    - From the faulty/correct ciphertext pairs, the DFA stage produced **3,650 key hypotheses in ~12 minutes**, recovering the full TrustZone AES key.

??? example "Attack 2 — loading a self-signed app into TrustZone"
    Here the glitch targets RSA signature verification of the secure-world app loader. By faulting the modulus *N* during verification, the attacker turns *N* into a number with a small factor, lets the (now factorable) signature check pass, and loads attacker code.

    - About **20%** of attempts faulted the targeted buffer.
    - **38 of 805** faulted modulus values were factorable (and thus exploitable).
    - Around **65 attempts** on average were needed to reach a desired exploitable fault.

!!! warning
    The numbers above are device- and SoC-specific (Snapdragon 805 / Krait). The technique generalizes to any platform where untrusted software can drive a regulator that is shared with a trusted domain, but exact margins, fault rates, and offsets must be re-characterized per chip.

## Mitigation

There is no single clean fix, since the exposure stems from a deliberate, energy-driven design choice. Layered defenses proposed:

- **Hardware guard bands** that cap regulator ranges to validated operating points, blocking out-of-spec frequency/voltage.
- **Separate regulator domains** for secure vs. non-secure execution so untrusted software cannot move the secure world's operating point.
- **Restrict DVFS access** behind the secure monitor / privileged firmware rather than the rich-OS kernel.
- **Algorithmic redundancy** (compute-and-verify, randomized timing) inside crypto so a single induced fault is detected rather than leaked.

## References

- [CLKSCREW: Exposing the Perils of Security-Oblivious Energy Management — USENIX Security 2017 (PDF)](https://www.usenix.org/system/files/conference/usenixsecurity17/sec17-tang.pdf)
- [USENIX presentation page](https://www.usenix.org/conference/usenixsecurity17/technical-sessions/presentation/tang)
- [The Morning Paper — CLKSCREW summary](https://blog.acolyer.org/2017/09/21/clkscrew-exposing-the-perils-of-security-oblivious-energy-management/)
