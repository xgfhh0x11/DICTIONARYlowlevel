# Multi-Screaming-Channel Attack

> An extension of Screaming Channels that combines leakage carried at multiple frequencies (including non-harmonic ones) — frequency diversity — to cut the traces needed and extend mixed-signal RF side-channel attacks to longer range.

## Mechanism

Screaming Channels (Camurati et al., ACM CCS 2018) showed that on **mixed-signal**
chips — where an analog/RF transceiver sits on the *same silicon die* as the
digital logic — the electromagnetic side-channel leakage of the digital part
(e.g. an AES computation) couples into the on-chip radio and is **broadcast by
the legitimate RF transmitter**. The attacker captures the radio signal meters
away and runs a standard EM/power side-channel attack on the demodulated
leakage. The leakage rides on the RF carrier and appears at **harmonics of the
digital clock frequency**.

Multi-Screaming-Channel Attacks (Guillaume, Pelcat, Nafkha, Salvador; 2025,
arXiv:2504.02979 / IACR ePrint 2025/617) build directly on this.

!!! note "The invariant: the same secret leaks at many frequencies, so combining them adds signal"
    The digital leakage is not confined to a single carrier — it is replicated at
    several leakage frequencies, and (a key finding) **not only at clock
    harmonics but also at non-harmonic frequencies**, which greatly increases the
    number of usable carriers. Each frequency is a noisy, partially independent
    observation of the *same* secret computation. By fusing several of them
    (**frequency diversity**), the effective SNR rises, so fewer captured traces
    are needed to recover the key, or the same key recovery becomes possible from
    farther away.

## Walkthrough

The attack is a profiled correlation-based key recovery, run per-frequency and
then combined.

1. **Locate carriers.** Identify multiple leakage frequencies in the captured
   RF spectrum — clock harmonics *and* the newly exploited non-harmonic ones.

2. **Capture per frequency.** Tune the SDR/receiver to each carrier and collect
   traces of the target's encryptions over the radio link.

3. **Attack per frequency.** Run a profiled **correlation power analysis (CPA)**
   per frequency, producing a score (e.g. guessing-entropy ranking) for the key.

4. **Combine (frequency fusion).** The paper evaluates two fusion strategies:
   - **Data fusion** — merge the normalized traces before attacking; requires the
     leakage profiles at the combined frequencies to match.
   - **Decision fusion** — attack each frequency independently and average the
     resulting scores; this works across the whole spectrum without needing the
     profiles to match, and is the more robust approach.

??? example "Target, range, and headline numbers"
    - **Target device:** a Nordic Semiconductor **nRF52832** SoC (BLE radio +
      Cortex-M on one die) running an unoptimized **tinyAES-128**.
    - **Method:** profiled CPA combined with brute-force key enumeration, scored
      by **guessing entropy**.
    - **Result:** frequency combination **roughly halves** the number of traces
      needed to reach a given attack success (cited as dividing the trace count
      by 2), and enables attacks at challenging distances — demonstrated at **15
      meters** and, for the first time, at **30 meters**.

## Mitigation

Screaming-channel countermeasures apply: improve **on-die isolation / shielding**
between the digital and RF blocks so digital activity does not modulate the
carrier; add **masking** and other algorithmic side-channel countermeasures so
the broadcast leakage is not exploitable; and use **spread-spectrum / clock
randomization** so leakage is not pinned to predictable carriers. Frequency
diversity specifically weakens single-frequency notch/filter defenses, so
mitigations must suppress the leakage *at its source* rather than at one carrier.

## References

- [Multi-Screaming-Channel Attacks: Frequency Diversity for Enhanced Attacks (arXiv:2504.02979)](https://arxiv.org/abs/2504.02979)
- [Multi-Screaming-Channel Attacks (IACR ePrint 2025/617)](https://eprint.iacr.org/2025/617)
- [Attacking at non-harmonic frequencies in screaming-channel attacks (arXiv:2311.15832)](https://arxiv.org/html/2311.15832v2)
