# GhostRace (CVE-2024-2193)
> Synchronization primitives built on conditional branches can be speculatively bypassed, turning architecturally race-free critical sections into Speculative Race Conditions that enable Speculative Concurrent Use-After-Free (SCUAF) leaks.

## Mechanism

!!! note "Bug class: Spectre-v1 applied to synchronization, not just bounds checks"
    Software enforces mutual exclusion with conditional branches — a `mutex_lock`, a spinlock test, a `cmpxchg` retry loop all ultimately gate a critical region on *"is the lock taken?"*. Architecturally these guarantee only one thread is inside the region at a time.

    GhostRace's insight is that the **guard is a conditional branch**, and conditional branches are subject to misprediction (Spectre-v1, CVE-2017-5753). An attacker who mistrains the branch predictor can make a victim thread **transiently enter a critical region that is already architecturally occupied** by another thread. During that transient window the usual concurrency invariant is violated:

    - Two threads are "inside" the same critical section microarchitecturally.
    - This re-introduces classic concurrency bugs — most importantly **use-after-free** — but on the speculative path. The paper calls these **Speculative Race Conditions (SRCs)** and the UAF variant **Speculative Concurrent Use-After-Free (SCUAF)**.

    SRCs leave **no architectural trace** (no crash, no deadlock), because the speculation is rolled back; but the transient memory accesses leave microarchitectural footprints (cache state) that a Spectre attacker reads via a side channel such as Flush+Reload. To make the tiny speculative window reliable, the researchers introduced **IPI storming** (CVE-2024-26602): flooding the victim CPU with inter-processor interrupts to slow the victim and widen the exploitation window, effectively single-stepping the race.

    Because every architecture with Spectre-v1-style conditional-branch misprediction is affected, GhostRace is cross-vendor (Intel, AMD, ARM, IBM) and OS/hypervisor-agnostic.

## Walkthrough

??? example "High-level conceptual flow (VUSec / IBM disclosure)"
    Conceptual steps only — no gadget chain:

    1. **Find SCUAF gadgets.** The researchers used the Coccinelle static-analysis tool to scan the Linux kernel for critical sections whose objects are freed, reporting on the order of ~1,283 potentially exploitable gadgets.

    2. **Mistrain the lock branch.** Train the branch predictor so the "lock held?" check mispredicts toward *not held*, letting a thread transiently slip into a region another thread already owns.

       ```text
       if (lock_is_free)        # branch mistrained -> speculatively "free"
           use(object)          # transient access to a concurrently-freed object
       ```

    3. **Widen the window with IPI storming.** Bombard the victim core with IPIs so the victim makes slow forward progress, giving the attacker a near-unbounded transient window to land the race repeatedly.

    4. **Exfiltrate.** The speculative access to freed/attacker-controlled memory encodes secret bytes into cache state; recover them with a Flush+Reload-style covert channel.

## Detection

- **IPI rate anomalies:** GhostRace's reliability depends on IPI storming; abnormally high inter-processor-interrupt counts toward a single CPU (visible in `/proc/interrupts`, perf, or hypervisor counters) are a key signal.
- **HPC monitoring:** elevated branch-misprediction and cache-miss/refill rates concentrated around contended locks.
- **Telemetry:** processes pinning a victim CPU and generating sustained interrupt pressure; tight retry loops around synchronization primitives.
- No reliable architectural artifact exists (the attack is by design invisible at the architectural level), so detection is heuristic/behavioral.

## Mitigation

- **Serializing synchronization primitives:** the researchers proposed inserting a serialization instruction (e.g., an `lfence`-style barrier) into lock primitives (~2-line change, reported ~5% overhead). Linux maintainers declined broad adoption on performance grounds.
- **IPI rate limiting:** Linux added IPI rate-limiting to blunt IPI storming, though the authors note it is not a complete fix.
- **Existing Spectre-v1 defenses** (speculation barriers around vulnerable gadgets, `array_index_nospec`-style hardening) apply to specific SCUAF gadgets.
- **Vendor guidance:** AMD (AMD-SB-7016) classifies it as relying on Spectre-v1-style mis-speculation and points to existing v1 mitigations; Xen and other projects issued advisories.

## References

- [GhostRace project page — VUSec](https://www.vusec.net/projects/ghostrace/)
- [GhostRace — IBM System Security Research](https://ibm.github.io/system-security-research-updates/2024/03/12/ghostrace)
- [AMD Security Bulletin AMD-SB-7016 (Speculative Race Conditions)](https://www.amd.com/en/resources/product-security/bulletin/amd-sb-7016.html)
- [CVE-2024-2193 (NVD via AWS ALAS)](https://explore.alas.aws.amazon.com/CVE-2024-2193.html)
