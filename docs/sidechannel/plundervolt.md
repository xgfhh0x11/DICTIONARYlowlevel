# Plundervolt (CVE-2019-11157)

> Software-controlled CPU undervolting injects faults into Intel SGX enclave computations, corrupting cryptographic results and memory-safety invariants from a privileged but non-enclave attacker.

## Mechanism

Modern Intel Core CPUs expose an undocumented but well-known privileged MSR interface that lets system software request a dynamic voltage offset ("undervolting") to save power. The same interface that trims voltage for efficiency can push core voltage *below* the level required for correct operation at a given frequency, causing transient computational faults inside the CPU.

!!! note
    The security boundary that breaks is **SGX integrity**. SGX guarantees the *confidentiality and integrity of enclave memory*, but it assumes the CPU computes correctly. Voltage is a system-wide analog property controlled by privileged software *outside* the enclave's protection domain. By driving voltage just past the reliability margin precisely while an enclave executes a target instruction (e.g., a multiply or an AES-NI round), an attacker flips bits **inside the CPU, before they are written to memory** — so memory encryption/integrity never sees a violation. The invariant assumed by SGX ("the processor faithfully executes my instructions") is silently false.

## Walkthrough

High-level reproduction following the public advisory and academic writeup:

1. **Gain the voltage interface.** The attacker is privileged (root / ring 0) but *not* trusted by the enclave — the canonical SGX threat model. They access the model-specific undervolting MSR.
2. **Characterize margins.** Sweep frequency/voltage offsets to find the narrow regime where a specific instruction class faults while the system stays otherwise stable. Multiplications and AES-NI are reliable fault targets.
3. **Synchronize.** Trigger the enclave to perform the targeted operation, then apply a brief, deep undervolt timed to that operation, returning to a safe voltage afterward.

    ```text
    set_undervolt(-V_offset)   # just below stability for target op
    enclave_call(target_op)    # e.g. AES round / index multiply
    set_undervolt(0)           # restore
    ```

4. **Exploit the fault.** Two demonstrated consequences:
    - **Crypto fault attacks.** A single faulty AES-NI or RSA-CRT result enables classic differential-fault-analysis key recovery.
    - **Memory-safety corruption.** Faulting a multiply used for array-index or pointer arithmetic produces out-of-bounds accesses *inside* otherwise-correct enclave code, breaking the enclave from within.

??? example "Why memory protection does not help"
    SGX's memory encryption engine protects bytes in DRAM. Plundervolt corrupts the value while it is still a register/ALU intermediate, so the corrupted value is what gets (validly) encrypted and stored. No integrity check fires.

## Detection

- **Telemetry on the undervolting MSR.** Writes to the voltage-control MSR are extremely rare on production servers. Hypervisor or kernel instrumentation that logs/alerts on these writes is the strongest signal.
- **Thermal/voltage anomaly monitoring.** Sudden, repeated voltage dips correlated with enclave activity are anomalous; platform telemetry (e.g., RAPL/PMU energy counters) may show out-of-profile excursions.
- **Crash/MCE patterns.** Aggressive undervolting often produces machine-check exceptions, unexpected enclave aborts, or non-deterministic results — clusters of such events warrant investigation.

## Mitigation

- **Microcode + BIOS update (INTEL-SA-00289).** Intel shipped a microcode update that, combined with a BIOS/firmware update, **disables the software undervolting interface** and reflects the locked state in SGX attestation, so remote verifiers can refuse enclaves on unpatched/over-voltable platforms.
- **Attestation gating.** Relying parties should require the post-patch TCB level so that a machine still exposing the voltage interface fails remote attestation.
- **Least privilege is insufficient by design** here — the attacker is assumed privileged — so the fix is removing the dangerous interface, not access control.
- **No action needed if SGX is unused**, per Intel's guidance; the attack targets enclave integrity specifically.

## References

- [Plundervolt project site](https://plundervolt.com/)
- [Intel Security Advisory INTEL-SA-00289 (CVE-2019-11157)](https://www.intel.com/content/www/us/en/security-center/advisory/intel-sa-00289.html)
- [NVD — CVE-2019-11157](https://nvd.nist.gov/vuln/detail/CVE-2019-11157)
