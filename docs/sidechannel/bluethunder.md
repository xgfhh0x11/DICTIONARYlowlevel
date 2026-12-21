# Bluethunder (SGX branch predictor)

> Abuse the CPU's **2-level (history-based) directional branch predictor** to leak input-dependent control flow inside an SGX enclave with far lower training overhead than PHT-only attacks like BranchScope.

## Mechanism

!!! note
    A simple directional predictor (the kind BranchScope attacks) indexes a
    Pattern History Table of 2-bit counters by branch address alone. Modern cores
    use a **2-level predictor**: a per-branch **history register** records the
    recent taken/not-taken pattern, and that history (combined with the address)
    indexes a second table of counters. The state space is therefore the
    *history*, not just a single counter — which is exactly what Bluethunder
    exploits. The invariant: the 2-level predictor's history/tables are
    **shared between the enclave and the co-resident attacker context** and are
    **not flushed on enclave exit**. By colliding its own branches into the same
    2-level structure, the attacker reads how the enclave's secret-dependent
    branch updated the *history-indexed* entry. Because one observation encodes a
    whole history pattern rather than one counter step, recovering the same
    control-flow bit needs **dramatically less training** than BranchScope —
    reported as a **52x** advantage — giving higher bandwidth and accuracy.

## Walkthrough

The attacker runs a malicious OS/sibling context against an enclave, single-step
or time-slice the enclave, and observe the shared 2-level directional predictor.

1. **Prime the 2-level predictor** by executing shadow branches that establish a
   known history pattern in the entry that collides with the enclave branch.

2. **Resume the enclave** so its secret-dependent conditional branch executes and
   updates the history-indexed counter.

3. **Probe** the colliding branch and measure mispredict vs. correct prediction,
   reading out how the enclave moved the history-indexed entry — i.e., the
   taken/not-taken outcome of the secret branch.

??? example "Reported case studies and results"
    ```
    Target:    Intel SGX enclave, 2-level directional branch predictor
    vs:        BranchScope (PHT-only) — Bluethunder ~52x lower training overhead
    Case 1:    vfprintf() in the Intel SGX SDK — extract format-string info
    Case 2:    RSA decryption in mbed TLS — recover the RSA private key with
               96.76% accuracy in a single run
    ```

!!! warning
    Like other SGX branch-predictor attacks, Bluethunder assumes a privileged
    adversary (malicious OS/hypervisor) able to schedule, interrupt, or
    single-step the victim enclave and to co-locate attacker code that collides
    in the predictor. It targets *control-flow* leakage; secret-dependent
    branches are the prerequisite.

## Detection

Generic and low-fidelity: monitor anomalous branch-misprediction rates or
unusually high enclave AEX/interrupt rates indicative of single-stepping.
Defenses are preventive.

## Mitigation

Flush/partition branch-predictor state on enclave entry/exit; disable SMT for
enclaves; write **branchless / data-oblivious** code for secret-dependent
decisions (no secret-controlled conditional branches); Zigzagger-style control
flow linearization (as proposed against Branch Shadowing).

## References

- [Bluethunder: A 2-level Directional Predictor Based Side-Channel Attack against SGX (TCHES 2020, Issue 1)](https://tches.iacr.org/index.php/TCHES/article/view/8401)
