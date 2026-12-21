# VoltJockey: Breaching TrustZone by Software-Controlled Voltage Manipulation

> A software-only fault-injection attack that abuses DVFS voltage control to glitch ARM (and Intel) CPUs into computation errors, extracting AES keys and forging RSA from inside/against TrustZone.

## Mechanism

!!! note "Bug class / invariant"
    Modern SoCs expose Dynamic Voltage and Frequency Scaling (DVFS) so privileged
    software can tune core voltage/frequency for power efficiency. The implicit
    invariant is that DVFS changes are benign and stay within safe operating
    margins. VoltJockey breaks this: by programming the DVFS unit to push a
    target core's **voltage** below safe levels at a precisely chosen moment, the
    attacker induces transient computation faults in a victim core — including
    secure-world (TrustZone) code — without any hardware tooling. Unlike CLKscrew
    (which manipulates frequency), manipulating voltage on a multi-core processor
    that shares a single voltage regulator across cores is stealthier and harder
    to prevent. Faulty intermediate results then enable classical fault-analysis
    cryptanalysis (e.g. differential fault analysis on AES).

## Walkthrough

High-level, from the CCS 2019 paper (academic, defensive):

1. From privileged normal-world software, drive the victim and attacker cores to
   configurations where a shared regulator lets the attacker influence the
   victim core's voltage.
2. Time a brief undervolt to coincide with a sensitive secure-world operation
   (e.g. an AES round), injecting a single-bit/byte fault.
3. Collect faulty and correct ciphertexts.
4. Apply differential fault analysis to recover the AES key; the paper also
   shows altering RSA output. Demonstrated on Qualcomm APQ8084AB and Intel
   i7-8550U.

## Detection

- Watch for unprivileged/privileged software making frequent, finely-timed DVFS
  voltage/frequency changes, especially around TEE/SMC invocations.
- Telemetry: abnormal voltage/frequency transition rates, undervolt requests
  near operating-margin limits, or fault/error-correction events spiking during
  secure-world activity.

## Mitigation

- Restrict and authenticate access to DVFS/voltage-control interfaces; deny
  untrusted (and ideally untrusted-privileged) software the ability to set
  out-of-spec voltages.
- Enforce safe operating-voltage limits in firmware/hardware so software cannot
  request dangerous undervolts.
- Harden secure-world crypto with fault-detection / redundant computation and
  verify-after-sign / verify-after-encrypt checks to detect injected faults.

## References

- [VoltJockey: Breaching TrustZone by Software-Controlled Voltage Manipulation (CCS 2019)](https://dl.acm.org/doi/pdf/10.1145/3319535.3354201)
- [ACM DL record](https://dl.acm.org/doi/10.1145/3319535.3354201)
