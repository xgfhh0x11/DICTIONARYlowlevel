# Spectre-HD / Spectre-SRV

> A transient-execution attack on speculative vectorization: when a core speculatively widens a loop into SIMD lanes despite uncertain memory dependencies, mis-speculation across the higher-dimensional iteration space leaks data, demonstrated on Apple M2.

## Mechanism

!!! note "Bug class / invariant crossed"
    To exploit data-level parallelism, a core may **speculatively vectorize**
    loops whose memory dependencies are unclear or rare, processing many
    iterations at once across SIMD lanes. When the optimistic assumption that
    lanes are independent turns out wrong, the vectorized work must be undone —
    but only the *architectural* result is rolled back. The transient
    computation over the **higher-dimensional iteration space** (multiple lanes
    / iterations executed at once) can read and act on values that the program
    order would never have exposed, and it leaves a microarchitectural
    footprint behind. The authors model this with *Microarchitectural Leakage
    Descriptors (MLD)*, a framework that captures how an optimization's
    speculative behavior maps secret-dependent data into observable state. The
    boundary crossed is the same Spectre invariant — secret data is consumed
    during squashed speculation — but the *source* of mis-speculation is the
    vectorizer's dependency prediction rather than a branch or store predictor,
    which is why prior branch/store-oriented defenses do not cover it.

## Walkthrough

High-level, from Karuppanan & Mirbagher Ajorpaz, *An Attack on The Speculative
Vectorization: Leakage from Higher Dimensional Speculation* (2023).

??? example "Conceptual reproduction"
    1. **Reverse-engineer the target microarchitecture.** The PoC characterizes
       the Apple M2 cache hierarchy to build a reliable timing primitive.
    2. **Construct a speculatively-vectorizable loop** whose memory dependency
       is ambiguous or infrequent, so the core widens it into SIMD lanes on the
       optimistic (wrong) assumption of independence.
    3. **Place secret-dependent access** inside the speculative lanes, so the
       transient widened execution touches attacker-observable structures.
    4. **Recover** the secret using a threaded cache-timing channel
       (distinguishing hits from misses, in the spirit of
       [Flush+Reload](flush-reload.md) / [Prime+Probe](prime-probe.md)).
    5. Generalize the leak source with the MLD model to reason about other
       speculative optimizations beyond branches and stores.

## Detection

!!! warning "Emerging class — few off-the-shelf signals"
    - **No vendor sysfs entry** exists for this specific vector; it is not yet
      a tracked CPU-vulnerabilities flag, so inventory must rely on CPU model
      and microarchitecture identification.
    - **Microarchitectural anomalies:** workloads that aggressively exercise
      vector units inside tight loops with unusual cache-miss / replay patterns
      (where PMU access exists) may warrant scrutiny.
    - **Behavioral telemetry:** untrusted code (e.g. browser JIT, sandboxed
      compute) that exhibits high-resolution self-timing loops paired with
      heavy SIMD use is a heuristic indicator, not a proof of attack.
    - Treat detection as research-grade; the practical posture is mitigation
      and least privilege rather than reliable runtime detection.

## Mitigation

- **Limit speculative vectorization of untrusted-data loops.** Where compilers
  or microarchitecture allow, avoid widening loops whose dependencies depend on
  attacker-influenced data, or insert speculation barriers around them.
- **Sandbox isolation.** Run untrusted code (especially browser/JIT workloads)
  with strong process isolation and site/origin separation so a transient leak
  cannot reach cross-domain secrets.
- **Reduce timing resolution** available to untrusted code (coarsen timers,
  jitter) to weaken the cache covert channel the attack depends on.
- **Vendor/microcode response.** As an emerging class, defer to processor
  vendor advisories and firmware updates as they characterize affected cores;
  generic Spectre constant-time discipline for secret handling still applies.

## References

- [Karuppanan & Mirbagher Ajorpaz — An Attack on The Speculative Vectorization: Leakage from Higher Dimensional Speculation (arXiv:2302.01131)](https://arxiv.org/abs/2302.01131)
- [PDF — arXiv:2302.01131](https://arxiv.org/pdf/2302.01131)
