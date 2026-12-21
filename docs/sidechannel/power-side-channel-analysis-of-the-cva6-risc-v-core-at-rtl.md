# Power Side-Channel Analysis of the CVA6 RISC-V Core at RTL Level (VeriSide)

> Demonstrates that a software AES implementation running on the open-source CVA6 RISC-V core leaks key material through power side channels detectable already at the RTL simulation stage, using the VeriSide profiling framework.

## Mechanism

Correlation Power Analysis (CPA) exploits the fact that a CPU's instantaneous power draw correlates with the data it processes: the number of bits set (Hamming weight) or the number of bits that *toggle* between two states (Hamming distance) in registers, buses, and datapath signals. When a secret key participates in an intermediate computation (e.g., an AES S-box output), the secret biases these toggle counts and therefore the power trace.

!!! note
    The boundary that breaks is the assumption that **software running on a general-purpose core is power-side-channel safe**. The CVA6 core was not designed as a leakage-resistant crypto unit, so a *software* AES routine executing on it produces data-dependent switching activity in shared datapath signals. The conceptual contribution of this work is *where* the leakage is observed: rather than measuring a fabricated chip with a probe, the authors evaluate leakage **at the RTL level in simulation**, before silicon exists. This lets the same CPA key-recovery succeed against a model of the core, proving the leak is intrinsic to the microarchitecture/datapath, not an artifact of board layout.

## Walkthrough

High-level reproduction following the public RESCUER-workshop / arXiv writeup:

1. **Build the RTL power model.** VeriSide instruments an RTL simulation of CVA6 to extract a power proxy directly from signal activity — represented as the **Hamming weight or Hamming distance of selected signals** sampled each cycle — "immediately after simulation without the additional overhead of waveform files."
2. **Collect simulated traces.** Run the software AES encryption on CVA6 over many plaintexts, recording one synthetic power trace per encryption from the RTL activity.

    ```text
    for each plaintext p in dataset:
        run_rtl_sim(cva6, aes_sw, p)
        trace[p] = hamming_activity(monitored_signals)   # power proxy
    ```

3. **Apply CPA.** For a leakage point (e.g., first-round S-box output), hypothesize each candidate key byte, compute the predicted Hamming weight/distance, and correlate the prediction against the trace set across all key guesses.

    ```text
    for kbyte_guess in 0..255:
        pred = hamming_model(sbox(p ^ kbyte_guess))
        corr[kbyte_guess] = pearson(pred, trace[:, t_leak])
    recovered = argmax(corr)     # correct key byte peaks in correlation
    ```

4. **Recover the key.** The correct key byte produces the highest correlation peak; repeating per byte yields the full AES key. The paper reports CPA "reveals significant leakage, enabling key recovery."

??? example "Why RTL-level evaluation matters defensively"
    Catching the leak in simulation means a designer can add countermeasures (masking, balanced logic, hardened crypto IP) *during development*, instead of discovering exploitable leakage after fabrication when fixes are far more expensive.

## Detection

- **Pre-silicon leakage assessment is the "detection" surface here.** RTL-level CPA / TVLA-style evaluation (as VeriSide enables) flags data-dependent switching before tape-out.
- **For deployed systems,** physical CPA detection is impractical from software; defenders instead treat any unprotected software crypto on a general-purpose core as power-leaky by assumption and verify the threat model (is physical/power-probe access feasible?).
- **Trace-count anomalies:** in environments with power instrumentation, large numbers of identical crypto operations under attacker-influenced inputs is the classic CPA precondition.

## Mitigation

- **Use side-channel-hardened crypto.** Replace naive software AES with masked / constant-power implementations, or offload to a leakage-resistant crypto accelerator.
- **Algorithmic masking & hiding.** Boolean masking of intermediates and activity-balancing reduce the correlation CPA depends on.
- **Design-time evaluation.** Integrate RTL power-leakage analysis (the workflow this paper advocates) into the SoC verification flow so RISC-V designs ship with quantified, mitigated leakage.
- **Physical-access controls.** Where power probing requires physical proximity, tamper resistance and restricting physical access raise the bar.

## References

- [arXiv:2512.21362 — Power Side-Channel Analysis of the CVA6 RISC-V Core at the RTL Level Using VeriSide](https://arxiv.org/abs/2512.21362)
- [arXiv PDF](https://arxiv.org/pdf/2512.21362)
