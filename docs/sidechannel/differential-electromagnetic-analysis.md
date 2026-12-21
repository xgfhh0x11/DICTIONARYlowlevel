# Differential Electromagnetic Analysis

> DEMA is the EM-emanation analog of DPA: statistical correlation of many near-field EM traces with a key-dependent intermediate to extract cryptographic keys.

## Mechanism

Switching CMOS gates radiate data-dependent electromagnetic emanations — a bit flip dissipates charge, emitting a measurable field. DEMA captures many EM traces near the chip while it processes varying inputs, partitions traces by a hypothesized key bit/intermediate, and computes a difference-of-means (or correlation); the correct hypothesis yields a statistically significant peak.

!!! note
    Agrawal, Archambeault, Rao, and Rohatgi ("The EM Side-Channel(s)") showed EM emanations are *multiple* signals — direct emanations and amplitude/angle-modulated carriers — each leaking somewhat different information, and that some EM channels can exceed the SNR of the power channel and leak even when DPA-style power countermeasures are present. Gandolfi, Mourtel, and Olivier (CHES 2001) gave concrete EM key-extraction results against smartcards.

## Walkthrough

1. **Probe.** Position a near-field H-field/E-field probe over the region of interest (decoupling caps, crypto core).
2. **Acquire.** Trigger and record thousands of traces over many plaintexts.
3. **Pre-process.** Align, filter, and where useful demodulate a carrier.
4. **Analyze.** For each key-byte hypothesis, predict an intermediate (e.g., S-box output Hamming weight) and run difference-of-means / CPA across traces.
5. **Select.** The hypothesis with the dominant differential peak is the key.

Demonstrated against COMP128, DES, and RSA on smartcards.

## Mitigation

EM shielding / Faraday enclosures, reduced-emanation design, masking/hiding, balanced/dual-rail logic, and noise injection — the DPA countermeasure family plus physical shielding.

## References

- [The EM Side-Channel(s) (Agrawal, Archambeault, Rao, Rohatgi)](https://bibbase.org/network/publication/agrawal-archambeault-rao-rohatgi-theemsidechannels-2002)
- [A Survey of Electromagnetic Side-Channel Attacks (arXiv:1903.07703)](https://arxiv.org/pdf/1903.07703)
