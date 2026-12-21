# Branch Shadowing (SGX BPU)

> Because SGX does not clear branch history on enclave exit, an attacker can "shadow" enclave branches at the same virtual addresses and read each branch's taken/not-taken outcome from the shared branch-prediction unit.

## Mechanism

!!! note
    The branch-prediction unit (BTB, directional predictor, LBR) is indexed by
    **virtual address** and is **shared across the enclave/non-enclave boundary**.
    The root cause Branch Shadowing exploits is that **Intel SGX does not clear
    the branch history when switching from enclave mode to non-enclave mode**.
    So the attacker maps a "shadow" copy of the enclave's code at the **same
    virtual addresses**, lets a single enclave branch execute, then exits and runs
    the shadow branch. If the BPU still holds the enclave branch's state, the
    shadow branch is predicted accordingly — and the attacker learns whether the
    enclave branch was **taken or not** (and, for indirect branches/returns, where
    it went). To turn this into per-branch resolution, the attacker uses the
    **APIC timer** to single-step / precisely interrupt the enclave so each
    measurement isolates one branch, and reads the outcome from the **Last Branch
    Record (LBR)** / **Intel PT** instead of noisy mispredict timing. The result
    is the enclave's fine-grained control-flow graph — one branch at a time.

## Walkthrough

The attacker is a malicious OS able to map memory, program the APIC timer, and
read LBR/Intel PT.

1. **Map shadow code** at the same virtual addresses as the enclave's branches so
   the shadow branches collide with the victim's in the BPU.

2. **Single-step the enclave** using APIC-timer interrupts so exactly one target
   branch executes per measurement window before an AEX (asynchronous exit).

3. **Probe the shadow branch** and read the BPU state via **LBR** / **Intel PT**
   to recover the enclave branch's taken/not-taken (or indirect target) — no
   reliance on inaccurate mispredict-timing measurements.

4. **Reconstruct control flow** branch by branch across the enclave execution.

??? example "Reported scope"
    ```
    Root cause : branch history not cleared on enclave -> non-enclave switch
    Leakage    : per-branch control flow (taken/not-taken; indirect targets)
    Readout    : Intel PT / LBR (precise) + APIC-timer single-stepping
    Broke      : ORAM-based defenses, Sanctum, SGX-Shield, T-SGX
    Defense    : Zigzagger (software control-flow obfuscation)
    Venue      : USENIX Security 2017 (Lee, Shih, Gera, T. Kim, H. Kim, Peinado)
    ```

!!! warning
    Branch Shadowing assumes a privileged adversary (malicious OS/hypervisor) — the
    standard SGX threat model — with control over scheduling, interrupts, and
    page mappings. It leaks control flow, so only secret-dependent branches are
    exposed; data-oblivious code denies it a signal.

## Detection

Detect the enabling primitive rather than the channel: anomalously high enclave
AEX/interrupt rates from APIC-timer single-stepping (the same signal AEX-counting
defenses watch for). The BPU collision itself is not directly observable by the
enclave.

## Mitigation

**Zigzagger**: linearize/obfuscate control flow so branches no longer map
secret-dependent decisions to distinguishable BPU states. More broadly: flush
branch history on enclave exit (hardware), data-oblivious/branchless
secret-dependent code, and AEX-rate monitoring to flag single-stepping.

## References

- [Inferring Fine-grained Control Flow Inside SGX Enclaves with Branch Shadowing (USENIX Security 2017)](https://www.usenix.org/conference/usenixsecurity17/technical-sessions/presentation/lee-sangho)
- [Preprint (arXiv:1611.06952)](https://arxiv.org/abs/1611.06952)
