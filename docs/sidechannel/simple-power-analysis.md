# Simple Power Analysis

> SPA (Kocher, Jaffe & Jun, CRYPTO 1999) reads secrets directly from a single or a few power traces by visually distinguishing key-dependent operations — classically square vs. multiply in RSA modular exponentiation.

## Mechanism

A CMOS device's instantaneous power draw depends on what it is doing: different instructions, and the same instruction on different data, switch different numbers of transistors. If the *sequence of operations* a cryptographic routine performs is itself secret-dependent, then the power trace — a graph of current over time — is a direct picture of the secret.

!!! note
    The invariant SPA exploits is that **secret-dependent control flow leaks through power**. As the canonical example, textbook "square-and-multiply" modular exponentiation scans the exponent bit by bit: it *always* squares, but it performs an extra multiply *only when the current exponent bit is 1*. Squaring and multiplication have distinguishable power signatures (different durations/peaks), so a single trace shows, for each exponent bit, whether a multiply followed the square — directly reading out the private RSA exponent `d`. The same logic applies to any key-dependent branch, table lookup, or conditional subtraction (e.g. in DES key schedule or modular reduction). SPA needs no statistics: unlike [../sidechannel/differential-power-analysis.md](differential-power-analysis.md), which uses correlation over thousands of traces to pull a signal out of noise, SPA recovers the key by *visual inspection* of one or a few traces whenever the per-operation difference exceeds the noise floor.

## Walkthrough

1. **Instrument power.** Insert a small shunt resistor in the device's ground/supply line and capture the voltage drop with an oscilloscope while the target performs one private-key operation (an RSA signature/decryption).
2. **Acquire a trace.** Record a single high-resolution trace spanning the full modular exponentiation.
3. **Segment into rounds.** Identify the repeating per-bit pattern. Each iteration begins with a squaring; the question is whether a multiply follows.
4. **Read the bits.** A square-only iteration corresponds to exponent bit 0; a square-*then*-multiply iteration corresponds to bit 1. Per the RSA illustration, the narrower peak is the squaring step and the broader peak is the multiplication step, "allowing exponent bits 0 and 1 to be distinguished."
5. **Reassemble the key.** Concatenating the recovered bits yields the private exponent directly from one trace.

??? example "The leaky operation sequence (left-to-right square-and-multiply)"
    ```c
    // r = base^d mod n  — the multiply is CONDITIONAL on the secret bit.
    r = 1;
    for (int i = nbits - 1; i >= 0; i--) {
        r = (r * r) mod n;            // SQUARE  : every iteration (always present)
        if (bit(d, i) == 1)
            r = (r * base) mod n;     // MULTIPLY: ONLY when d_i == 1  <-- leaks d_i
    }
    // Power trace per bit:
    //   d_i = 0 :  [ square ]
    //   d_i = 1 :  [ square ][ multiply ]   <-- visibly longer / extra peak
    ```
    Because the multiply's presence is visible in the trace, an attacker transcribes the exponent bit-for-bit. The fix is to make every iteration look identical (see Mitigation).

## Detection

SPA is a passive measurement of the target itself, so the *victim* cannot observe the attack. Defenders instead audit *implementations* for the leak: any cryptographic primitive with a secret-dependent branch, loop count, or conditional arithmetic step is SPA-exploitable and should be flagged in code review and confirmed on a bench leakage setup.

## Mitigation

!!! note
    The defense is algorithmic, not electrical: remove the secret from the *operation sequence*.

- **Constant control flow.** Ensure "there are no secret values which affect the conditional branches" — make every exponent bit execute the same operations.
- **Square-and-multiply-always / Montgomery ladder.** Perform a multiply every iteration (discarding it on a 0 bit) or use a Montgomery powering ladder, so the trace is identical regardless of key bits.
- **Blinding.** Exponent/message blinding randomizes the data each run so even residual data-dependent leakage cannot be aggregated across traces (also a prerequisite defense against DPA).

## References

- [Kocher, Jaffe & Jun — Differential Power Analysis (CRYPTO 1999)](https://www.paulkocher.com/doc/DifferentialPowerAnalysis.pdf)
- [Power analysis — overview of SPA and the RSA square/multiply example](https://en.wikipedia.org/wiki/Power_analysis)
